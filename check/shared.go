// The check commands of confined, DAVid, SoloMail, GoLogDB, and PHC-clock-sync each hold a copy of this file. Change
// the five copies together.

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

var architectures = []string{"arm64", "amd64"}

// homeName and temporaryName are the directories of the work directory that serve as HOME and TMPDIR.
const homeName, temporaryName = "home", "tmp"

func preparedCommand(directory string, env []string, name string, arguments ...string) *exec.Cmd {
	prepared := exec.Command(name, arguments...)
	prepared.Dir, prepared.Env = directory, append(os.Environ(), env...)
	return prepared
}

func runPrepared(command *exec.Cmd) error {
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(command.Args, " "), err)
	}
	return nil
}

func run(log io.Writer, directory string, env []string, name string, arguments ...string) error {
	command := preparedCommand(directory, env, name, arguments...)
	command.Stdout, command.Stderr = log, log
	return runPrepared(command)
}

// Callers of capturedOutput compare and join its text, which therefore has its final newlines trimmed.
func capturedOutput(log io.Writer, directory string, env []string, name string, arguments ...string) (string, error) {
	command := preparedCommand(directory, env, name, arguments...)
	var text strings.Builder
	command.Stdout, command.Stderr = &text, log
	if err := runPrepared(command); err != nil {
		return "", err
	}
	return strings.TrimRight(text.String(), "\n"), nil
}

type check struct {
	name string
	body func(log io.Writer) error
}

// inParallel runs the checks at the same time, prints each log whole, and fails if any check failed.
func inParallel(checks []check) error {
	logs := make([]*os.File, len(checks))
	results := make([]chan error, len(checks))
	for i, current := range checks {
		log, err := os.CreateTemp("", "log.")
		if err != nil {
			return err
		}
		defer log.Close()
		logs[i], results[i] = log, make(chan error, 1)
		go func() {
			err := current.body(log)
			if err != nil {
				fmt.Fprintln(log, err)
			}
			results[i] <- err
		}()
	}
	var failed error
	for i, current := range checks {
		if <-results[i] == nil {
			fmt.Printf("=== The check %s passed.\n", current.name)
		} else {
			fmt.Printf("=== The check %s failed.\n", current.name)
			failed = errors.New("a check failed")
		}
		if _, err := logs[i].Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.Copy(os.Stdout, logs[i]); err != nil {
			return err
		}
	}
	return failed
}

// dnfInstall holds a lock that the checks of the other repositories on this instance also take, because one dnf runs
// at a time.
func dnfInstall(packages ...string) error {
	lock, err := os.OpenFile("/var/tmp/check-dnf.lock", os.O_RDONLY|os.O_CREATE, 0o666)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return run(os.Stdout, "", nil, "dnf", append([]string{"-y", "-q", "install"}, packages...)...)
}

// workDirectory returns a directory that user nobody owns, outside /tmp, which is memory on Fedora. It holds a copy of each
// source under its name, and the builds and tests of this process and its children write there.
func workDirectory(sources map[string]string) (string, error) {
	work, err := os.MkdirTemp("/var/tmp", "c.")
	if err != nil {
		return "", err
	}
	for name, source := range sources {
		source, err = filepath.EvalSymlinks(source)
		if err == nil {
			err = run(os.Stdout, "", nil, "cp", "-a", source, filepath.Join(work, name))
		}
		if err != nil {
			return work, err
		}
	}
	for _, name := range []string{homeName, temporaryName} {
		if err := os.Mkdir(filepath.Join(work, name), 0o755); err != nil {
			return work, err
		}
	}
	return work, errors.Join(run(os.Stdout, "", nil, "chown", "-R", "nobody:nobody", work), os.Chmod(work, 0o755),
		os.Setenv("CGO_ENABLED", "0"), os.Setenv("GOFLAGS", "-trimpath -buildvcs=false"))
}

// runUnprivileged runs a copy of this program with the arguments as nobody, with the primary group alone and with
// no_new_privs set.
func runUnprivileged(work string, arguments ...string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := os.ReadFile(executable)
	if err != nil {
		return err
	}
	// go run leaves the executable in a directory that only the user who runs it can enter.
	copied := filepath.Join(work, "check-program")
	if err := os.WriteFile(copied, program, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(copied, 0o755); err != nil {
		return err
	}
	command := exec.Command(copied, arguments...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	for _, name := range []string{"GOPATH", "GOCACHE", "GOMODCACHE", "XDG_CACHE_HOME"} {
		os.Unsetenv(name)
	}
	command.Env = append(os.Environ(), "HOME="+filepath.Join(work, homeName), "TMPDIR="+filepath.Join(work, temporaryName))
	finished := make(chan error)
	go func() {
		// no_new_privs belongs to a thread and passes to the processes that the thread starts. The thread ends with
		// this goroutine, which keeps it locked.
		runtime.LockOSThread()
		if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0); errno != 0 {
			finished <- errno
			return
		}
		finished <- command.Run()
	}()
	return <-finished
}

func gofmt(log io.Writer, directory string) error {
	goroot, err := capturedOutput(log, directory, nil, "go", "env", "GOROOT")
	if err != nil {
		return err
	}
	unformatted, err := capturedOutput(log, directory, nil, goroot+"/bin/gofmt", "-l", ".")
	if err == nil && unformatted != "" {
		err = errors.New("gofmt would change these files: " + unformatted)
	}
	return err
}

// exitOnFailure runs the check and exits with status 1 when it fails or a signal arrived.
func exitOnFailure(body func() error) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err := body()
	if err == nil && len(signals) > 0 {
		err = fmt.Errorf("the check received %s and stopped", <-signals)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		os.Exit(1)
	}
}
