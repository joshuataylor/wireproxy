package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/landlock-lsm/go-landlock/landlock"

	"github.com/akamensky/argparse"
	"github.com/windtf/wireproxy"
	"golang.zx2c4.com/wireguard/device"
	"suah.dev/protect"
)

// an argument to denote that this process was spawned by -d
const daemonProcess = "daemon-process"

// defaultConfigPaths lists where wireproxy looks for a config file when -c is
// not given. os.UserHomeDir covers Windows, where HOME is usually unset.
func defaultConfigPaths() []string {
	paths := []string{"/etc/wireproxy/wireproxy.conf"}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".config", "wireproxy.conf"))
	}
	return paths
}

var version = "1.0.8-dev"

func panicIfError(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// attempts to pledge and panic if it fails
// this does nothing on non-OpenBSD systems
func pledgeOrPanic(promises string) {
	panicIfError(protect.Pledge(promises))
}

// attempts to unveil and panic if it fails
// this does nothing on non-OpenBSD systems
func unveilOrPanic(path string, flags string) {
	panicIfError(protect.Unveil(path, flags))
}

// get the executable path via syscalls or infer it from argv
func executablePath() string {
	programPath, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	return programPath
}

// check if default config file paths exist
func configFilePath() (string, bool) {
	for _, path := range defaultConfigPaths() {
		if _, err := os.Stat(path); err == nil {
			return path, true
		}
	}
	return "", false
}

// get the file paths for TLS cert and key from the config
func tlsFilePaths(routines []wireproxy.RoutineSpawner) []string {
	var paths []string
	for _, routine := range routines {
		http, ok := routine.(*wireproxy.HTTPConfig)
		if !ok {
			continue
		}
		if http.CertFile != "" {
			paths = append(paths, http.CertFile)
		}
		if http.KeyFile != "" {
			paths = append(paths, http.KeyFile)
		}
	}
	return paths
}

func lock(stage string, roFilles ...string) {
	switch stage {
	case "boot":
		exePath := executablePath()
		// OpenBSD
		unveilOrPanic("/", "r")
		unveilOrPanic(exePath, "x")
		// only allow standard stdio operation, file reading, networking, and exec
		// also remove unveil permission to lock unveil
		pledgeOrPanic("stdio rpath inet dns proc exec")
		// Linux
		panicIfError(landlock.V11.BestEffort().RestrictPaths(
			landlock.RODirs("/"),
			landlock.RWFiles("/dev/null").IgnoreIfMissing(),
		))
		// wireproxy never signals or opens an abstract UNIX socket to a
		// process outside its own domain (ABI V6+).
		panicIfError(landlock.V11.BestEffort().RestrictScoped())
	case "boot-daemon":
	case "read-config":
		// OpenBSD
		pledgeOrPanic("stdio rpath inet dns")
	case "ready":
		// no file access is allowed from now on, only networking
		// OpenBSD
		pledgeOrPanic("stdio inet dns")
		// Linux
		net.DefaultResolver.PreferGo = true // needed to lock down dependencies

		// We need to define the static rules beforehand,
		// so we can add the provided dynamic rules

		rules := []landlock.Rule{
			landlock.ROFiles("/etc/resolv.conf").IgnoreIfMissing(),
			landlock.ROFiles("/dev/fd").IgnoreIfMissing(),
			landlock.ROFiles("/dev/zero").IgnoreIfMissing(),
			landlock.ROFiles("/dev/urandom").IgnoreIfMissing(),
			landlock.ROFiles("/etc/localtime").IgnoreIfMissing(),
			landlock.ROFiles("/proc/self/stat").IgnoreIfMissing(),
			landlock.ROFiles("/proc/self/status").IgnoreIfMissing(),
			landlock.ROFiles("/usr/share/locale").IgnoreIfMissing(),
			landlock.ROFiles("/proc/self/cmdline").IgnoreIfMissing(),
			landlock.ROFiles("/usr/share/zoneinfo").IgnoreIfMissing(),
			landlock.ROFiles("/proc/sys/kernel/version").IgnoreIfMissing(),
			landlock.ROFiles("/proc/sys/kernel/ngroups_max").IgnoreIfMissing(),
			landlock.ROFiles("/proc/sys/kernel/cap_last_cap").IgnoreIfMissing(),
			landlock.ROFiles("/proc/sys/vm/overcommit_memory").IgnoreIfMissing(),
			landlock.RWFiles("/dev/log").WithResolveUnix().IgnoreIfMissing(),
			landlock.RWFiles("/dev/null").IgnoreIfMissing(),
			landlock.RWFiles("/dev/full").IgnoreIfMissing(),
			landlock.RWFiles("/proc/self/fd").IgnoreIfMissing(),
		}

		if len(roFilles) > 0 {
			for _, file := range roFilles {
				rules = append(rules, landlock.ROFiles(file).IgnoreIfMissing())
			}
		}

		panicIfError(landlock.V11.BestEffort().RestrictPaths(rules...))

	default:
		panic("invalid stage")
	}
}

func extractPort(addr string) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		panic(fmt.Errorf("failed to extract port from %s: %w", addr, err))
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		panic(fmt.Errorf("failed to extract port from %s: %w", addr, err))
	}

	return uint16(port)
}

func lockNetwork(sections []wireproxy.RoutineSpawner, infoAddr *string) {
	var rules []landlock.Rule
	if infoAddr != nil && *infoAddr != "" {
		rules = append(rules, landlock.BindTCP(extractPort(*infoAddr)))
	}

	for _, section := range sections {
		switch section := section.(type) {
		case *wireproxy.TCPServerTunnelConfig:
			rules = append(rules, landlock.ConnectTCP(extractPort(section.Target)))
		case *wireproxy.HTTPConfig:
			rules = append(rules, landlock.BindTCP(extractPort(section.BindAddress)))
		case *wireproxy.TCPClientTunnelConfig:
			rules = append(rules, landlock.BindTCP(uint16(section.BindAddress.Port)))
		case *wireproxy.Socks5Config:
			rules = append(rules, landlock.BindTCP(extractPort(section.BindAddress)))
		case *wireproxy.SNIConfig:
			rules = append(rules, landlock.BindTCP(extractPort(section.BindAddress)))
		}
	}

	// V4 restricts TCP only. V10+ would also restrict UDP, which needs rules for
	// the WireGuard bind, UDP tunnels, SOCKS5 UDP ASSOCIATE and DNS first.
	panicIfError(landlock.V4.BestEffort().RestrictNet(rules...))
}

func main() {
	s := make(chan os.Signal, 1)
	signal.Notify(s, syscall.SIGINT, syscall.SIGQUIT)
	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		<-s
		cancel()
	}()

	exePath := executablePath()

	isDaemonProcess := len(os.Args) > 1 && os.Args[1] == daemonProcess
	args := os.Args
	if isDaemonProcess {
		args = []string{args[0]}
		args = append(args, os.Args[2:]...)
	}
	parser := argparse.NewParser("wireproxy", "Userspace wireguard client for proxying")

	configs := parser.StringList("c", "config", &argparse.Options{Help: "Path of configuration file (can be specified multiple times)"})
	silent := parser.Flag("s", "silent", &argparse.Options{Help: "Silent mode"})
	daemon := parser.Flag("d", "daemon", &argparse.Options{Help: "Make wireproxy run in background"})
	info := parser.String("i", "info", &argparse.Options{Help: "Specify the address and port for exposing health status"})
	logFile := parser.String("l", "log", &argparse.Options{Help: "Path to log file for verbose debugging output"})
	printVerison := parser.Flag("v", "version", &argparse.Options{Help: "Print version"})
	configTest := parser.Flag("n", "configtest", &argparse.Options{Help: "Configtest mode. Only check the configuration file for validity."})

	err := parser.Parse(args)
	if err != nil {
		fmt.Print(parser.Usage(err))
		return
	}

	if *printVerison {
		fmt.Printf("wireproxy, version %s\n", version)
		return
	}

	if len(*configs) == 0 {
		if path, config_exist := configFilePath(); config_exist {
			*configs = []string{path}
		} else {
			fmt.Println("configuration path is required")
			return
		}
	}

	// Open log file before sandboxing (the FD remains writable through landlock/pledge)
	var logFileHandle *os.File
	if *logFile != "" {
		logFileHandle, err = os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("Failed to open log file: %s", err)
		}
	}

	if isDaemonProcess {
		lock("boot-daemon")
	} else {
		lock("boot")
	}

	if !*daemon {
		lock("read-config")
	}

	var confs []*wireproxy.Configuration
	for _, configPath := range *configs {
		conf, err := wireproxy.ParseConfig(configPath)
		if err != nil {
			log.Fatal(err)
		}
		confs = append(confs, conf)
	}

	if *configTest {
		fmt.Println("Config OK")
		return
	}

	var allRoutines []wireproxy.RoutineSpawner
	for _, conf := range confs {
		allRoutines = append(allRoutines, conf.Routines...)
	}
	lockNetwork(allRoutines, info)

	if isDaemonProcess {
		os.Stdout, _ = os.Open(os.DevNull)
		os.Stderr, _ = os.Open(os.DevNull)
		*daemon = false
	}

	if *daemon {
		args[0] = daemonProcess
		cmd := exec.Command(exePath, args...)
		err = cmd.Start()
		if err != nil {
			fmt.Println(err.Error())
		}
		return
	}

	// Set up logging output
	var logWriter io.Writer = os.Stderr
	if logFileHandle != nil {
		mw := io.MultiWriter(os.Stderr, logFileHandle)
		log.SetOutput(mw)
		wireproxy.SetLogOutput(mw)
		logWriter = mw
	}

	// Wireguard doesn't allow configuring which FD to use for logging
	// https://github.com/WireGuard/wireguard-go/blob/master/device/logger.go#L39
	// so redirect STDOUT to STDERR, we don't want to print anything to STDOUT anyways
	os.Stdout = os.Stderr
	logLevel := device.LogLevelVerbose
	if *silent {
		logLevel = device.LogLevelSilent
	}

	lock("ready", tlsFilePaths(allRoutines)...)

	for _, conf := range confs {
		tun, err := wireproxy.StartWireguard(conf, logLevel, logWriter)
		if err != nil {
			log.Fatal(err)
		}

		for _, spawner := range conf.Routines {
			go spawner.SpawnRoutine(tun)
		}

		tun.StartPingIPs()

		if *info != "" {
			// Copy the address before clearing it below: the goroutine may
			// not run until after `*info = ""`.
			infoAddr := *info
			go func() {
				err := http.ListenAndServe(infoAddr, tun)
				if err != nil {
					panic(err)
				}
			}()
			// only bind info endpoint to the first tunnel
			*info = ""
		}
	}

	<-ctx.Done()
}
