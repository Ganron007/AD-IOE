package smb

import (
	"net"
	"testing"
)

func TestStartRelayReturnsBindErrorSynchronously(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = StartRelay(RelayOptions{ListenAddr: ln.Addr().String(), TargetHost: "127.0.0.1", Action: "shares"})
	if err == nil {
		t.Fatal("StartRelay must return the bind error")
	}
}

func TestStartSensorReturnsBindErrorSynchronously(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = StartSensor(SensorOptions{SMB2Addr: ln.Addr().String(), Shares: map[string]map[string]string{}})
	if err == nil {
		t.Fatal("StartSensor must return the bind error")
	}
}
