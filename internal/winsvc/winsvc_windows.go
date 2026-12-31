package winsvc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func DefaultDataDir() string {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "PasskeyGateway")
}

func elevated(err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_OWNER) || errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		return fmt.Errorf("%w (run this from a terminal opened with \"Run as administrator\")", err)
	}
	return err
}

// SecureDir creates the data folder and limits it to SYSTEM, administrators and
// the service's own account. Every user may create folders in ProgramData, so
// one that exists already is checked first.
func SecureDir(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return elevated(err)
	}
	// FA is full access; 0x1301bf is "modify". OICI passes both on to files.
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + serviceSID(serviceName) + ")")
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	// Made with its final permissions, so that there is no moment without them.
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = windows.CreateDirectory(path, sa)
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return elevated(err)
	}
	if err := checkDir(path); err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return elevated(windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil))
}

// checkDir refuses a folder that someone else controls. They could keep access
// to it, or put another one in its place.
func checkDir(path *uint16) error {
	h, err := windows.CreateFile(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return elevated(err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("it is a link to another folder; remove the link, or pass the folder itself with -data")
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("it is a file, not a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid) || owner.Equals(me.User.Sid) {
		return nil
	}
	return errors.New("the folder belongs to another user, who could change the gateway's data; remove it and try again")
}

func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct {
	serve func(context.Context, func()) error
}

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx, func() { close(ready) }) }()
	for {
		select {
		case <-ready:
			ready = nil
			status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		case err := <-done:
			if err != nil {
				return true, 1 // a failure code, so that Windows restarts the service
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
			}
		}
	}
}

func Run(serve func(context.Context, func()) error) error {
	return svc.Run(serviceName, handler{serve})
}

func open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, elevated(err)
	}
	s, err := m.OpenService(serviceName)
	if err != nil {
		m.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, errors.New("the service is not installed")
		}
		return nil, nil, elevated(err)
	}
	return m, s, nil
}

func waitFor(s *mgr.Service, want svc.State) error {
	for range 150 {
		q, err := s.Query()
		if err != nil {
			return err
		}
		if q.State == want {
			return nil
		}
		if want == svc.Running && q.State == svc.Stopped {
			return errors.New("the service stopped while starting; see gateway.log in the data folder")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the service did not respond within 30 seconds")
}

func stop(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	return waitFor(s, svc.Stopped)
}

func start(s *mgr.Service) error {
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitFor(s, svc.Running)
}

func with(fn func(*mgr.Service) error) error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	return fn(s)
}

func Start() error { return with(start) }
func Stop() error  { return with(stop) }
func Uninstall() error {
	return with(func(s *mgr.Service) error {
		if err := stop(s); err != nil {
			return err
		}
		return s.Delete()
	})
}

// Install copies the program to Program Files, where ordinary users cannot
// replace it, and creates or updates the service.
func Install(dataDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return elevated(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err == nil {
		defer s.Close()
		if err := stop(s); err != nil {
			return err
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return elevated(err)
	} else {
		s = nil
	}

	exe, err := copyProgram()
	if err != nil {
		return elevated(err)
	}
	if err := SecureDir(dataDir); err != nil {
		return err
	}
	if s == nil {
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName:      "Passkey Gateway",
			Description:      "Protects HTTP applications behind passkey sign-in.",
			StartType:        mgr.StartAutomatic,
			ServiceStartName: account,
		}, "run", "-data", dataDir)
		if err != nil {
			return elevated(err)
		}
		defer s.Close()
	} else {
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = windows.ComposeCommandLine([]string{exe, "run", "-data", dataDir})
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	}
	again := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{again, again, again}, 86400); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	return start(s)
}

func copyProgram() (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(base, "PasskeyGateway", "passkey-gateway.exe")
	if strings.EqualFold(src, dst) {
		return dst, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dst, os.Rename(tmp, dst)
}
