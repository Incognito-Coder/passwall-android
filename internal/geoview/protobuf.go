package geoview

import (
	"bufio"
	"fmt"
	"io"
	"os"
)

const (
	wireVarint   uint8 = 0
	wireFixed64  uint8 = 1
	wireBytes    uint8 = 2
	wireStartGrp uint8 = 3
	wireEndGrp   uint8 = 4
	wireFixed32  uint8 = 5

	maxEntrySizeBytes = 128 * 1024 * 1024
)

func readVarintFromReader(r *bufio.Reader) (val uint64, eofClean bool, err error) {
	var shift uint
	for i := 0; i < 10; i++ {
		b, readErr := r.ReadByte()
		if readErr != nil {
			if readErr == io.EOF && i == 0 {
				return 0, true, io.EOF
			}
			return 0, false, fmt.Errorf("%w: %v", ErrInvalidProtobuf, readErr)
		}
		if i == 9 && b > 1 {
			return 0, false, fmt.Errorf("%w: varint overflow", ErrInvalidProtobuf)
		}
		val |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return val, false, nil
		}
		shift += 7
	}
	return 0, false, fmt.Errorf("%w: varint too long", ErrInvalidProtobuf)
}

func discardFromReader(r *bufio.Reader, n int) error {
	if n == 0 {
		return nil
	}
	discarded, err := r.Discard(n)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProtobuf, err)
	}
	if discarded != n {
		return fmt.Errorf("%w: short skip", ErrInvalidProtobuf)
	}
	return nil
}

func consumeVarint(b []byte, pos int) (uint64, int, error) {
	var val uint64
	var shift uint
	for i := 0; i < 10; i++ {
		if pos >= len(b) {
			return 0, pos, fmt.Errorf("%w: truncated varint", ErrInvalidProtobuf)
		}
		by := b[pos]
		pos++
		if i == 9 && by > 1 {
			return 0, pos, fmt.Errorf("%w: varint overflow", ErrInvalidProtobuf)
		}
		val |= uint64(by&0x7f) << shift
		if by < 0x80 {
			return val, pos, nil
		}
		shift += 7
	}
	return 0, pos, fmt.Errorf("%w: varint too long", ErrInvalidProtobuf)
}

func consumeBytes(b []byte, pos int) ([]byte, int, error) {
	length, nextPos, err := consumeVarint(b, pos)
	if err != nil {
		return nil, pos, err
	}
	if length > uint64(len(b)-nextPos) {
		return nil, pos, fmt.Errorf("%w: length-delimited field exceeds message bounds", ErrInvalidProtobuf)
	}
	end := nextPos + int(length)
	return b[nextPos:end], end, nil
}

func skipField(b []byte, pos int, wireType uint8) (int, error) {
	switch wireType {
	case wireVarint:
		_, nextPos, err := consumeVarint(b, pos)
		return nextPos, err
	case wireFixed64:
		if len(b)-pos < 8 {
			return pos, fmt.Errorf("%w: truncated fixed64", ErrInvalidProtobuf)
		}
		return pos + 8, nil
	case wireBytes:
		_, nextPos, err := consumeBytes(b, pos)
		return nextPos, err
	case wireFixed32:
		if len(b)-pos < 4 {
			return pos, fmt.Errorf("%w: truncated fixed32", ErrInvalidProtobuf)
		}
		return pos + 4, nil
	case wireStartGrp, wireEndGrp:
		return pos, fmt.Errorf("%w: unsupported group wire type %d", ErrInvalidProtobuf, wireType)
	default:
		return pos, fmt.Errorf("%w: unknown wire type %d", ErrInvalidProtobuf, wireType)
	}
}

func nextTag(b []byte, pos int) (fieldNum uint64, wireType uint8, nextPos int, err error) {
	tag, nextPos, err := consumeVarint(b, pos)
	if err != nil {
		return 0, 0, pos, err
	}
	fieldNum = tag >> 3
	if fieldNum == 0 {
		return 0, 0, pos, fmt.Errorf("%w: zero field number", ErrInvalidProtobuf)
	}
	return fieldNum, uint8(tag & 0x7), nextPos, nil
}

// streamEntryMessages streams field-1 length-delimited entry payloads from a GeoIPList/GeoSiteList file
// using one reused scratch buffer to keep heap allocations bounded on low-memory Android devices.
func streamEntryMessages(path string, fn func(entryBytes []byte) (stop bool, err error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 64*1024)
	scratch := make([]byte, 0, 64*1024)

	for {
		tag, cleanEOF, err := readVarintFromReader(r)
		if err != nil {
			if cleanEOF {
				return nil
			}
			return err
		}

		fieldNum := tag >> 3
		wireType := uint8(tag & 0x7)
		if fieldNum == 0 {
			return fmt.Errorf("%w: zero top-level field number", ErrInvalidProtobuf)
		}

		if fieldNum == 1 && wireType == wireBytes {
			length, lenErr := readRequiredVarint(r)
			if lenErr != nil {
				return lenErr
			}
			if length > maxEntrySizeBytes {
				return fmt.Errorf("%w: entry size %d exceeds safety cap", ErrInvalidProtobuf, length)
			}
			n := int(length)
			if cap(scratch) < n {
				scratch = make([]byte, n)
			}
			buf := scratch[:n]
			if _, readErr := io.ReadFull(r, buf); readErr != nil {
				return fmt.Errorf("%w: truncated entry payload: %v", ErrInvalidProtobuf, readErr)
			}
			stop, cbErr := fn(buf)
			if cbErr != nil {
				return cbErr
			}
			if stop {
				return nil
			}
			continue
		}

		switch wireType {
		case wireVarint:
			if _, err := readRequiredVarint(r); err != nil {
				return err
			}
		case wireFixed64:
			if err := discardFromReader(r, 8); err != nil {
				return err
			}
		case wireBytes:
			length, lenErr := readRequiredVarint(r)
			if lenErr != nil {
				return lenErr
			}
			if length > maxEntrySizeBytes {
				return fmt.Errorf("%w: top-level field size %d exceeds safety cap", ErrInvalidProtobuf, length)
			}
			if err := discardFromReader(r, int(length)); err != nil {
				return err
			}
		case wireFixed32:
			if err := discardFromReader(r, 4); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported top-level wire type %d", ErrInvalidProtobuf, wireType)
		}
	}
}

func readRequiredVarint(r *bufio.Reader) (uint64, error) {
	v, cleanEOF, err := readVarintFromReader(r)
	if err != nil {
		if cleanEOF {
			return 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidProtobuf)
		}
		return 0, err
	}
	return v, nil
}
