package rpc

import (
	"fmt"
	"strings"

	ms_scmr "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-scmr"
	ms_tsch "github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/ms-tsch"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ms-protocols/msproto"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/ndr"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/syntax"
	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"

	rpcread "github.com/Ganron007/AD-IOE/internal/adapters/rpc/read"
)

// HostOpsOptions configures an authenticated SMB/RPC host operation.
type HostOpsOptions = rpcread.HostOpsOptions

func smbIPCDial(opts HostOpsOptions) (*smbclient.Client, error) {
	return rpcread.SMBIPCDial(opts)
}

func withPipe(opts HostOpsOptions, pipe string, sid syntax.SyntaxID, fn func(ndr.Invoker) error) error {
	c, err := smbIPCDial(opts)
	if err != nil {
		return err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	rpc, done, err := msproto.NewPipeBinder(c, pipe).Bind(sid)
	if err != nil {
		return err
	}
	defer done()
	return fn(rpc)
}

// ServiceExec creates and starts a service via SCMR (psexec-style execution)
// and removes the temporary service after execution.
func ServiceExec(opts HostOpsOptions, serviceName, command string) (string, error) {
	return ServiceExecWithOptions(opts, serviceName, command, true)
}

// ServiceExecWithOptions creates and starts a service via SCMR. With cleanup
// true (the default used by ServiceExec) the service is deleted and its handle
// closed after the command runs, matching Manticore's CreateAndRun semantics.
func ServiceExecWithOptions(opts HostOpsOptions, serviceName, command string, cleanup bool) (string, error) {
	if strings.TrimSpace(serviceName) == "" || strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("rpc: service name and command are required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	scm := ms_scmr.New(c)
	if err := scm.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect svcctl: %w", err)
	}
	defer scm.Close()
	if cleanup {
		if err := scm.CreateAndRun(serviceName, command); err != nil {
			return "", fmt.Errorf("rpc: service exec: %w", err)
		}
		return fmt.Sprintf("service %q created, started and removed", serviceName), nil
	}
	mgr, err := scm.OpenSCManager(ms_scmr.SCManagerCreateService)
	if err != nil {
		return "", fmt.Errorf("rpc: open SCM: %w", err)
	}
	defer scm.CloseHandle(mgr)
	svc, err := scm.CreateService(mgr, serviceName, serviceName, command, ms_scmr.ServiceAllAccess)
	if err != nil {
		return "", fmt.Errorf("rpc: create service: %w", err)
	}
	// Start error is expected for non-service commands; the process has run.
	_ = scm.StartService(svc)
	if err := scm.CloseHandle(svc); err != nil {
		return "", fmt.Errorf("rpc: close service: %w", err)
	}
	return fmt.Sprintf("service %q created and started (retained; --cleanup=false)", serviceName), nil
}

// ServiceCreate creates a service via SCMR.
func ServiceCreate(opts HostOpsOptions, name, displayName, binPath string) (string, error) {
	if name == "" || binPath == "" {
		return "", fmt.Errorf("rpc: service name and binary path are required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	scm := ms_scmr.New(c)
	if err := scm.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect svcctl: %w", err)
	}
	defer scm.Close()
	mgr, err := scm.OpenSCManager(ms_scmr.SCManagerAllAccess)
	if err != nil {
		return "", fmt.Errorf("rpc: open SCM: %w", err)
	}
	defer scm.CloseHandle(mgr)
	svc, err := scm.CreateService(mgr, name, displayName, binPath, ms_scmr.ServiceAllAccess)
	if err != nil {
		return "", fmt.Errorf("rpc: create service: %w", err)
	}
	_ = scm.CloseHandle(svc)
	return fmt.Sprintf("service %q created", name), nil
}

// ServiceControl opens a service and sends start/stop/delete.
func ServiceControl(opts HostOpsOptions, action, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("rpc: service name is required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	scm := ms_scmr.New(c)
	if err := scm.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect svcctl: %w", err)
	}
	defer scm.Close()
	access := ms_scmr.SCManagerConnect
	var svcAccess uint32
	switch action {
	case "start":
		svcAccess = ms_scmr.ServiceStart | ms_scmr.ServiceQueryStatus
	case "stop":
		svcAccess = ms_scmr.ServiceStop | ms_scmr.ServiceQueryStatus
	case "delete":
		svcAccess = ms_scmr.ServiceDelete
	default:
		return "", fmt.Errorf("rpc: unknown service action %q", action)
	}
	mgr, err := scm.OpenSCManager(access)
	if err != nil {
		return "", fmt.Errorf("rpc: open SCM: %w", err)
	}
	defer scm.CloseHandle(mgr)
	svc, err := scm.OpenService(mgr, name, svcAccess)
	if err != nil {
		return "", fmt.Errorf("rpc: open service: %w", err)
	}
	defer scm.CloseHandle(svc)
	switch action {
	case "start":
		if err := scm.StartService(svc); err != nil {
			return "", fmt.Errorf("rpc: start service: %w", err)
		}
	case "stop":
		if _, err := scm.ControlService(svc, ms_scmr.ServiceControlStop); err != nil {
			return "", fmt.Errorf("rpc: stop service: %w", err)
		}
	case "delete":
		if err := scm.DeleteService(svc); err != nil {
			return "", fmt.Errorf("rpc: delete service: %w", err)
		}
	}
	return fmt.Sprintf("service %q %s requested", name, action), nil
}

// TaskRegister registers a scheduled task whose action runs command.
func TaskRegister(opts HostOpsOptions, path, command string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("rpc: task path and command are required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	ts := ms_tsch.New(c)
	if err := ts.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect schrpc: %w", err)
	}
	defer ts.Close()
	// BuildTaskXML escapes the command and creates an on-demand task without a
	// stale trigger.
	id, err := ts.RegisterTask(path, ms_tsch.BuildTaskXML(command, ""))
	if err != nil {
		return "", fmt.Errorf("rpc: register task: %w", err)
	}
	return fmt.Sprintf("task %q registered (%s)", path, id), nil
}

// TaskControl runs or deletes a registered task.
func TaskControl(opts HostOpsOptions, action, path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("rpc: task path is required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	ts := ms_tsch.New(c)
	if err := ts.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect schrpc: %w", err)
	}
	defer ts.Close()
	switch action {
	case "run":
		if _, err := ts.Run(path); err != nil {
			return "", fmt.Errorf("rpc: run task: %w", err)
		}
	case "delete":
		if err := ts.Delete(path); err != nil {
			return "", fmt.Errorf("rpc: delete task: %w", err)
		}
	default:
		return "", fmt.Errorf("rpc: unknown task action %q", action)
	}
	return fmt.Sprintf("task %q %s requested", path, action), nil
}

// TaskExec registers, runs and deletes a scheduled task via MS-TSCH.
func TaskExec(opts HostOpsOptions, taskPath, command string) (string, error) {
	if strings.TrimSpace(taskPath) == "" || strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("rpc: task path and command are required")
	}
	c, err := smbIPCDial(opts)
	if err != nil {
		return "", err
	}
	defer c.TreeDisconnect()
	defer c.Disconnect()
	ts := ms_tsch.New(c)
	if err := ts.Connect(); err != nil {
		return "", fmt.Errorf("rpc: connect schrpc: %w", err)
	}
	defer ts.Close()
	taskName := strings.TrimPrefix(strings.TrimSpace(taskPath), `\`)
	if err := ts.RegisterRunDelete(taskName, command, ""); err != nil {
		return "", fmt.Errorf("rpc: task exec: %w", err)
	}
	return fmt.Sprintf("task %q registered, run and deleted", taskPath), nil
}
