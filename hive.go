package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ═══════════════════════════════════════════════════════════════
// REGF PARSER
// ═══════════════════════════════════════════════════════════════

const (
	hbinStart   = 0x1000
	regSZ       = 1
	regExpandSZ = 2
	regBinary   = 3
	regDWORD    = 4
	regDWORDBE  = 5
	regLink     = 6
	regMultiSZ  = 7
	regQWORD    = 11
)

var regTypeNames = map[uint32]string{0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
	5: "REG_DWORD_BE", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESCRIPTOR",
	10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD"}

type hive struct {
	data         []byte
	root         uint32
	Name         string
	LastWrite    time.Time
	Major, Minor uint32
	ChecksumOK   bool
	Dirty        bool
	HbinsSize    uint32
	lost         map[uint32]bool // cells that should hold a key, a list or a value and do not
}

func openHive(data []byte) (*hive, error) {
	if len(data) < hbinStart+32 {
		return nil, errors.New("file is too small to be a registry hive")
	}
	if string(data[:4]) != "regf" {
		return nil, fmt.Errorf("not a registry hive (signature %q, expected \"regf\")", printable(data[:4]))
	}
	h := &hive{data: data, lost: map[uint32]bool{}}
	h.Dirty = le32(data, 4) != le32(data, 8)
	h.LastWrite = filetime(le64(data, 12))
	h.Major, h.Minor = le32(data, 20), le32(data, 24)
	h.root = le32(data, 36)
	h.HbinsSize = le32(data, 40)
	h.Name = utf16le(data[48:112])
	var x uint32
	for i := 0; i < 508; i += 4 {
		x ^= le32(data, i)
	}
	if x == 0xFFFFFFFF {
		x = 0xFFFFFFFE
	} else if x == 0 {
		x = 1
	}
	h.ChecksumOK = x == le32(data, 508)
	if string(data[hbinStart:hbinStart+4]) != "hbin" {
		return nil, errors.New("first hive bin (hbin) is missing — file may be truncated or encrypted")
	}
	if _, err := h.key(h.root); err != nil {
		return nil, fmt.Errorf("root key unreadable: %v", err)
	}
	return h, nil
}

// cell returns the data of the cell at a hive-relative offset.
func (h *hive) cell(off uint32) ([]byte, error) {
	if off == 0xFFFFFFFF {
		return nil, errors.New("null cell offset")
	}
	abs := int64(hbinStart) + int64(off)
	if abs < hbinStart || abs+4 > int64(len(h.data)) {
		return nil, fmt.Errorf("cell offset 0x%x out of range", off)
	}
	size := int32(le32(h.data, int(abs)))
	if size < 0 {
		size = -size
	}
	if size < 8 || abs+int64(size) > int64(len(h.data)) {
		return nil, fmt.Errorf("bad cell size %d at 0x%x", size, off)
	}
	return h.data[abs+4 : abs+int64(size)], nil
}

type regKey struct {
	h          *hive
	off        uint32
	Name       string
	LastWrite  time.Time
	nSub, nVal uint32
	subList    uint32
	valList    uint32
	Flags      uint16
}

func (h *hive) key(off uint32) (*regKey, error) {
	c, err := h.cell(off)
	if err != nil {
		return nil, err
	}
	if len(c) < 76 || string(c[:2]) != "nk" {
		return nil, fmt.Errorf("cell 0x%x is not a key (nk)", off)
	}
	k := &regKey{h: h, off: off, Flags: le16(c, 2), LastWrite: filetime(le64(c, 4)),
		nSub: le32(c, 20), subList: le32(c, 28), nVal: le32(c, 36), valList: le32(c, 40)}
	nl := int(le16(c, 72))
	if 76+nl > len(c) {
		return nil, fmt.Errorf("key name overflows cell 0x%x", off)
	}
	if k.Flags&0x0020 != 0 {
		k.Name = latin1(c[76 : 76+nl])
	} else {
		k.Name = utf16le(c[76 : 76+nl])
	}
	return k, nil
}

func (h *hive) Root() *regKey {
	k, _ := h.key(h.root)
	return k
}

// listOffsets resolves lf/lh/li/ri subkey lists into nk offsets.
func (h *hive) listOffsets(off uint32, depth int, out *[]uint32) error {
	if depth > 8 {
		return errors.New("subkey list nesting too deep")
	}
	c, err := h.cell(off)
	if err != nil {
		return err
	}
	if len(c) < 4 {
		return errors.New("short subkey list")
	}
	n := int(le16(c, 2))
	switch string(c[:2]) {
	case "lf", "lh":
		for i := 0; i < n && 4+i*8+4 <= len(c); i++ {
			*out = append(*out, le32(c, 4+i*8))
		}
	case "li":
		for i := 0; i < n && 4+i*4+4 <= len(c); i++ {
			*out = append(*out, le32(c, 4+i*4))
		}
	case "ri":
		for i := 0; i < n && 4+i*4+4 <= len(c); i++ {
			if len(*out) > 5000000 {
				return errors.New("subkey lists refer to each other")
			}
			if err := h.listOffsets(le32(c, 4+i*4), depth+1, out); err != nil {
				h.lost[le32(c, 4+i*4)] = true
			}
		}
	default:
		return fmt.Errorf("unknown subkey list %q", printable(c[:2]))
	}
	return nil
}

func (k *regKey) Subkeys() []*regKey {
	if k.nSub == 0 || k.subList == 0xFFFFFFFF {
		return nil
	}
	var offs []uint32
	if err := k.h.listOffsets(k.subList, 0, &offs); err != nil || len(offs) < int(k.nSub) {
		k.h.lost[k.subList] = true // the readable part is still used
	}
	out := make([]*regKey, 0, len(offs))
	for _, o := range offs {
		sk, err := k.h.key(o)
		if err != nil {
			k.h.lost[o] = true
			continue
		}
		out = append(out, sk)
	}
	return out
}

func (k *regKey) Sub(name string) *regKey {
	for _, sk := range k.Subkeys() {
		if strings.EqualFold(sk.Name, name) {
			return sk
		}
	}
	return nil
}

// Open walks a backslash path below this key ("Root\\InventoryApplicationFile").
func (k *regKey) Open(path string) *regKey {
	cur := k
	for _, part := range strings.Split(strings.Trim(path, `\/`), `\`) {
		if part == "" {
			continue
		}
		if cur = cur.Sub(part); cur == nil {
			return nil
		}
	}
	return cur
}

type regValue struct {
	Name string
	Type uint32
	Data []byte
}

func (k *regKey) Values() []regValue {
	if k.nVal == 0 || k.valList == 0xFFFFFFFF {
		return nil
	}
	list, err := k.h.cell(k.valList)
	if err != nil {
		k.h.lost[k.valList] = true
		return nil
	}
	var out []regValue
	for i := 0; i < int(k.nVal) && i*4+4 <= len(list); i++ {
		vc, err := k.h.cell(le32(list, i*4))
		if err != nil || len(vc) < 20 || string(vc[:2]) != "vk" {
			k.h.lost[le32(list, i*4)] = true
			continue
		}
		nl := int(le16(vc, 2))
		dsz := le32(vc, 4)
		doff := le32(vc, 8)
		v := regValue{Type: le32(vc, 12)}
		if 20+nl <= len(vc) {
			if le16(vc, 16)&0x0001 != 0 {
				v.Name = latin1(vc[20 : 20+nl])
			} else {
				v.Name = utf16le(vc[20 : 20+nl])
			}
		}
		switch {
		case dsz&0x80000000 != 0: // resident data (≤ 4 bytes in the offset field)
			n := int(dsz & 0x7FFFFFFF)
			buf := make([]byte, 4)
			binary.LittleEndian.PutUint32(buf, doff)
			v.Data = buf[:min(n, 4)]
		case dsz == 0:
		default:
			v.Data = k.h.valueData(doff, int(dsz))
			if len(v.Data) < int(dsz) {
				k.h.lost[doff] = true
			}
		}
		out = append(out, v)
	}
	return out
}

func (h *hive) valueData(off uint32, size int) []byte {
	c, err := h.cell(off)
	if err != nil {
		return nil
	}
	if size > 16344 && len(c) >= 8 && string(c[:2]) == "db" {
		n := int(le16(c, 2))
		segs, err := h.cell(le32(c, 4))
		if err != nil {
			return nil
		}
		var out []byte
		for i := 0; i < n && i*4+4 <= len(segs) && len(out) < size; i++ {
			s, err := h.cell(le32(segs, i*4))
			if err != nil {
				break
			}
			out = append(out, s[:min(len(s), 16344, size-len(out))]...)
		}
		return out
	}
	return c[:min(size, len(c))]
}

func (v regValue) String() string {
	switch v.Type {
	case regSZ, regExpandSZ, regLink:
		return utf16le(v.Data)
	case regMultiSZ:
		u := make([]uint16, len(v.Data)/2)
		for i := range u {
			u[i] = le16(v.Data, i*2)
		}
		var parts []string
		for _, s := range strings.Split(string(utf16.Decode(u)), "\x00") {
			if s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " | ")
	case regDWORD:
		if len(v.Data) >= 4 {
			return strconv.FormatUint(uint64(le32(v.Data, 0)), 10)
		}
	case regDWORDBE:
		if len(v.Data) >= 4 {
			return strconv.FormatUint(uint64(binary.BigEndian.Uint32(v.Data)), 10)
		}
	case regQWORD:
		if len(v.Data) >= 8 {
			return strconv.FormatUint(le64(v.Data, 0), 10)
		}
	}
	if len(v.Data) > 64 {
		return fmt.Sprintf("%x… (%d bytes)", v.Data[:64], len(v.Data))
	}
	return fmt.Sprintf("%x", v.Data)
}

func (v regValue) Uint() (uint64, bool) {
	switch {
	case v.Type == regDWORD && len(v.Data) >= 4:
		return uint64(le32(v.Data, 0)), true
	case v.Type == regQWORD && len(v.Data) >= 8:
		return le64(v.Data, 0), true
	case v.Type == regSZ || v.Type == regExpandSZ:
		s := strings.TrimSpace(utf16le(v.Data))
		if strings.HasPrefix(strings.ToLower(s), "0x") {
			n, err := strconv.ParseUint(s[2:], 16, 64)
			return n, err == nil
		}
		n, err := strconv.ParseUint(s, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func valueMap(k *regKey) map[string]regValue {
	m := map[string]regValue{}
	for _, v := range k.Values() {
		m[strings.ToLower(v.Name)] = v
	}
	return m
}

func vstr(m map[string]regValue, name string) string {
	if v, ok := m[strings.ToLower(name)]; ok {
		return strings.TrimSpace(v.String())
	}
	return ""
}
