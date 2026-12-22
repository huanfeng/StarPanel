package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"starpanel/internal/easytier"
	"starpanel/internal/publish"
	"starpanel/internal/punch"
	"starpanel/internal/stun"
)

const defaultNetSocket = "/run/starpanel-net/agent.sock"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return runWeb(ctx, nil)
	}
	switch args[0] {
	case "web":
		return runWeb(ctx, args[1:])
	case "rendezvous":
		return runRendezvous(ctx, args[1:])
	case "verify":
		return runVerifier(ctx, args[1:])
	case "net":
		return runNet(ctx, args[1:])
	case "stun-tcp":
		return runTCPSTUN(ctx, args[1:])
	case "pair-code":
		if len(args) != 1 {
			return errors.New("usage: starpanel pair-code")
		}
		code, err := punch.NewPairCode()
		if err == nil {
			fmt.Println(code)
		}
		return err
	case "-h", "--help", "help":
		fmt.Println("StarPanel [web | net | rendezvous | stun-tcp | verify | pair-code]")
		fmt.Println("Run a subcommand with -h for its flags.")
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q; use starpanel -h", args[0])
	}
}

// runNet 是 starpanel-net 容器的入口：以 root 和 NET_ADMIN、NET_RAW 权限运行需要虚拟网卡的 EasyTier 配置。
func runNet(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("net", flag.ContinueOnError)
	socket := flags.String("socket", defaultNetSocket, "Unix socket shared with the web container")
	dir := flags.String("dir", "/var/lib/starpanel-net", "directory for verified programs; must not be shared")
	runDir := flags.String("run-dir", "/tmp/starpanel-net", "directory for runtime configuration containing secrets; use tmpfs")
	uid := flags.Int("uid", 65532, "user ID of the web process allowed to connect")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	return easytier.ServeAgent(ctx, *socket, *dir, *runDir, *uid)
}

func runTCPSTUN(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("stun-tcp", flag.ContinueOnError)
	address := flags.String("listen", ":3478", "IPv4 TCP STUN listen address")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", *address)
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("TCP STUN listening on %s", listener.Addr())
	return stun.ServeTCP(ctx, listener)
}

func runRendezvous(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("rendezvous", flag.ContinueOnError)
	listen := flags.String("listen", ":3478", "UDP listen address")
	publicSTUN := flags.Bool("public-stun", false, "also answer unauthenticated, rate-limited STUN Binding requests")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	key := os.Getenv("NAT_TRAVERSE_KEY")
	if len(key) < 32 {
		return errors.New("NAT_TRAVERSE_KEY must contain at least 32 bytes")
	}
	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	log.Printf("Rendezvous listening on %s (UDP; public STUN: %t)", conn.LocalAddr(), *publicSTUN)
	return punch.Serve(ctx, conn, key, *publicSTUN)
}

func runVerifier(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	listen := flags.String("listen", ":9443", "public HTTPS listen address")
	domain := flags.String("domain", "", "allowed target hostname or domain suffix")
	cert := flags.String("tls-cert", "", "TLS certificate chain file")
	keyFile := flags.String("tls-key", "", "TLS private key file")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if *cert == "" || *keyFile == "" {
		return errors.New("verify requires -tls-cert and -tls-key")
	}
	handler, err := publish.Verifier(os.Getenv("NAT_TRAVERSE_KEY"), *domain)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("HTTPS verifier listening on %s (/verify)", listener.Addr())
	return serveHTTP(ctx, listener, handler, *cert, *keyFile)
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments to %s; see -h", flags.Name())
	}
	return nil
}

func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler, cert, key string) error {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      12 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	shutdownComplete := make(chan struct{})
	stopShutdown := context.AfterFunc(ctx, func() {
		defer close(shutdownComplete)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	})
	defer func() {
		if !stopShutdown() {
			<-shutdownComplete
		}
	}()

	var err error
	if cert != "" {
		err = server.ServeTLS(listener, cert, key)
	} else {
		err = server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
