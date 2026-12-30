package handlers

import (
	"errors"
	"io"
	"os"
	"syscall"
)

func checkLocalPath(path string, mode os.FileMode, dir bool, uid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return verifyLocalInfo(info, mode, dir, uid)
}

func verifyLocalInfo(info os.FileInfo, mode os.FileMode, dir bool, uid int) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(uid) || info.Mode().Perm() != mode ||
		(dir && !info.IsDir()) || (!dir && (!info.Mode().IsRegular() || stat.Nlink != 1)) {
		return errors.New("unexpected ownership, permissions or file type")
	}
	return nil
}

func verifyLocalFile(f *os.File, mode os.FileMode, uid int) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return verifyLocalInfo(info, mode, false, uid)
}

func readLocalPrivate(path string, limit int64, uid int) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err := verifyLocalFile(file, 0600, uid); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("private file exceeds its limit")
	}
	return b, nil
}
