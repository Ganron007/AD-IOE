package smb

import (
	"fmt"
	"io"
	"os"
	"time"

	smbclient "github.com/TheManticoreProject/Manticore/network/smb/client"
	"github.com/TheManticoreProject/Manticore/windows/fileflags"
)

// PutFile uploads localPath to remotePath on share, overwriting an existing
// file. It returns the number of bytes written.
func PutFile(host string, port int, creds Credentials, share, remotePath, localPath string, timeout time.Duration) (int64, error) {
	if remotePath == "" || localPath == "" {
		return 0, fmt.Errorf("smb: remote and local paths are required")
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return 0, fmt.Errorf("smb: read local file: %w", err)
	}
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return 0, err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return 0, fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	h, err := c.OpenFile(remotePath, smbclient.OpenOptions{
		DesiredAccess:     fileflags.GENERIC_WRITE,
		ShareAccess:       fileflags.FILE_SHARE_READ | fileflags.FILE_SHARE_WRITE,
		CreateDisposition: fileflags.FILE_OVERWRITE_IF,
		CreateOptions:     fileflags.FILE_NON_DIRECTORY_FILE,
	})
	if err != nil {
		return 0, fmt.Errorf("smb: open remote file: %w", err)
	}
	defer c.CloseFile(h)
	var total int64
	var offset uint64
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 1024*1024 {
			chunk = chunk[:1024*1024]
		}
		n, err := c.WriteFile(h, offset, chunk)
		if err != nil {
			return total, fmt.Errorf("smb: write remote file: %w", err)
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		total += int64(n)
		offset += uint64(n)
		data = data[n:]
	}
	return total, nil
}

// DeleteFile removes a remote file.
func DeleteFile(host string, port int, creds Credentials, share, remotePath string, timeout time.Duration) error {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	if err := c.DeleteFile(remotePath); err != nil {
		return fmt.Errorf("smb: delete file: %w", err)
	}
	return nil
}

// RenameFile moves/renames a remote file or directory.
func RenameFile(host string, port int, creds Credentials, share, oldPath, newPath string, timeout time.Duration) error {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	if err := c.RenameFile(oldPath, newPath); err != nil {
		return fmt.Errorf("smb: rename: %w", err)
	}
	return nil
}

// CreateDirectory creates a remote directory.
func CreateDirectory(host string, port int, creds Credentials, share, remotePath string, timeout time.Duration) error {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	if err := c.CreateDirectory(remotePath); err != nil {
		return fmt.Errorf("smb: mkdir: %w", err)
	}
	return nil
}

// DeleteDirectory removes an empty remote directory.
func DeleteDirectory(host string, port int, creds Credentials, share, remotePath string, timeout time.Duration) error {
	c, err := dialAuthed(host, port, creds, timeout)
	if err != nil {
		return err
	}
	defer c.Disconnect()
	if err := c.TreeConnect(share); err != nil {
		return fmt.Errorf("smb: tree connect %q: %w", share, err)
	}
	defer c.TreeDisconnect()
	if err := c.DeleteDirectory(remotePath); err != nil {
		return fmt.Errorf("smb: rmdir: %w", err)
	}
	return nil
}
