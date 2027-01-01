// Command mksyso turns a Windows .ico file into a COFF resource object
// (rsrc_windows.syso) that `go build` links so the resulting .exe shows the
// icon in Explorer. It is a tiny, dependency-free replacement for the external
// `rsrc` tool, using only the standard library — so building Adnesia's icon
// needs no third-party tool and no network.
//
//	go run ./tools/mksyso Adnesia_EXE_Icon.ico cmd/adnesia/rsrc_windows.syso
//
// It builds RT_ICON resources (one per image in the .ico) plus one
// RT_GROUP_ICON that references them, as an amd64 COFF object with the
// relocations the linker needs for the resource data pointers.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

var le = binary.LittleEndian

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mksyso <in.ico> <out.syso>")
		os.Exit(2)
	}
	ico, err := os.ReadFile(os.Args[1])
	must(err)
	out, err := build(ico)
	must(err)
	must(os.WriteFile(os.Args[2], out, 0o644))
	fmt.Printf("wrote %s (%d bytes)\n", os.Args[2], len(out))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mksyso:", err)
		os.Exit(1)
	}
}

const (
	rtIcon      = 3
	rtGroupIcon = 14
	subdirFlag  = 0x80000000
)

type entry struct {
	width, height, colors, reserved byte
	planes, bits                    uint16
	bytesInRes, offset              uint32
}

func align4(n int) int { return (n + 3) &^ 3 }

func build(ico []byte) ([]byte, error) {
	if len(ico) < 6 || le.Uint16(ico[2:]) != 1 {
		return nil, fmt.Errorf("not an .ico file")
	}
	n := int(le.Uint16(ico[4:]))
	if n == 0 {
		return nil, fmt.Errorf("icon has no images")
	}
	entries := make([]entry, n)
	images := make([][]byte, n)
	for i := 0; i < n; i++ {
		b := ico[6+i*16:]
		e := entry{b[0], b[1], b[2], b[3], le.Uint16(b[4:]), le.Uint16(b[6:]), le.Uint32(b[8:]), le.Uint32(b[12:])}
		entries[i] = e
		if int(e.offset)+int(e.bytesInRes) > len(ico) {
			return nil, fmt.Errorf("image %d out of bounds", i)
		}
		images[i] = ico[e.offset : e.offset+e.bytesInRes]
	}

	// RT_GROUP_ICON directory: references each RT_ICON by resource ID (i+1).
	grp := make([]byte, 6+14*n)
	le.PutUint16(grp[2:], 1)
	le.PutUint16(grp[4:], uint16(n))
	for i, e := range entries {
		o := 6 + i*14
		grp[o], grp[o+1], grp[o+2], grp[o+3] = e.width, e.height, e.colors, e.reserved
		le.PutUint16(grp[o+4:], e.planes)
		le.PutUint16(grp[o+6:], e.bits)
		le.PutUint32(grp[o+8:], e.bytesInRes)
		le.PutUint16(grp[o+12:], uint16(i+1))
	}

	// Resource directory layout within the .rsrc section:
	//   root -> type dirs (RT_ICON, RT_GROUP_ICON)
	//        -> name dirs (one per resource id)
	//        -> data entries
	//        -> raw data
	const dirHdr, dirEnt, dataEnt = 16, 8, 16
	rootSz := dirHdr + 2*dirEnt
	type3Sz := dirHdr + n*dirEnt
	type14Sz := dirHdr + 1*dirEnt
	nameDirSz := dirHdr + 1*dirEnt
	numNameDirs := n + 1
	numData := n + 1

	offType3 := rootSz
	offType14 := offType3 + type3Sz
	offNameDirs := offType14 + type14Sz
	offData := offNameDirs + numNameDirs*nameDirSz
	offRaw := offData + numData*dataEnt

	// Raw data offsets (4-byte aligned).
	rawOff := make([]int, n)
	cur := offRaw
	for i := range images {
		rawOff[i] = cur
		cur += align4(len(images[i]))
	}
	grpOff := cur
	cur += align4(len(grp))
	secSize := cur

	sec := make([]byte, secSize)
	dirHeader := func(off, idEntries int) {
		le.PutUint16(sec[off+14:], uint16(idEntries))
	}
	dirEntry := func(off int, id, ptr uint32) {
		le.PutUint32(sec[off:], id)
		le.PutUint32(sec[off+4:], ptr)
	}

	// root
	dirHeader(0, 2)
	dirEntry(dirHdr, rtIcon, uint32(offType3)|subdirFlag)
	dirEntry(dirHdr+dirEnt, rtGroupIcon, uint32(offType14)|subdirFlag)
	// type RT_ICON
	dirHeader(offType3, n)
	for i := 0; i < n; i++ {
		dirEntry(offType3+dirHdr+i*dirEnt, uint32(i+1), uint32(offNameDirs+i*nameDirSz)|subdirFlag)
	}
	// type RT_GROUP_ICON
	dirHeader(offType14, 1)
	dirEntry(offType14+dirHdr, 1, uint32(offNameDirs+n*nameDirSz)|subdirFlag)
	// name dirs (language level) -> data entries (leaf, no subdir flag)
	for i := 0; i < n; i++ {
		nd := offNameDirs + i*nameDirSz
		dirHeader(nd, 1)
		dirEntry(nd+dirHdr, 0, uint32(offData+i*dataEnt))
	}
	gnd := offNameDirs + n*nameDirSz
	dirHeader(gnd, 1)
	dirEntry(gnd+dirHdr, 0, uint32(offData+n*dataEnt))
	// data entries: OffsetToData holds the section-relative raw offset and is
	// relocated to an RVA at link time.
	for i := 0; i < n; i++ {
		de := offData + i*dataEnt
		le.PutUint32(sec[de:], uint32(rawOff[i]))
		le.PutUint32(sec[de+4:], uint32(len(images[i])))
	}
	gde := offData + n*dataEnt
	le.PutUint32(sec[gde:], uint32(grpOff))
	le.PutUint32(sec[gde+4:], uint32(len(grp)))
	// raw data
	for i := range images {
		copy(sec[rawOff[i]:], images[i])
	}
	copy(sec[grpOff:], grp)

	// Relocations: one per data entry's OffsetToData field.
	numReloc := numData
	reloc := make([]byte, 10*numReloc)
	for k := 0; k < numReloc; k++ {
		o := k * 10
		le.PutUint32(reloc[o:], uint32(offData+k*dataEnt)) // VirtualAddress
		le.PutUint32(reloc[o+4:], 0)                       // symbol index 0
		le.PutUint16(reloc[o+8:], 3)                       // IMAGE_REL_AMD64_ADDR32NB
	}

	// One static symbol for the .rsrc section (relocation target).
	sym := make([]byte, 18)
	copy(sym[0:8], ".rsrc\x00\x00\x00")
	le.PutUint16(sym[12:], 1) // section number
	sym[16] = 3               // IMAGE_SYM_CLASS_STATIC
	strtab := make([]byte, 4)
	le.PutUint32(strtab, 4)

	// COFF file header.
	ptrSymbols := 20 + 40 + len(sec) + len(reloc)
	hdr := make([]byte, 20)
	le.PutUint16(hdr[0:], 0x8664) // AMD64
	le.PutUint16(hdr[2:], 1)      // 1 section
	le.PutUint32(hdr[8:], uint32(ptrSymbols))
	le.PutUint32(hdr[12:], 1) // 1 symbol

	// Section header.
	sh := make([]byte, 40)
	copy(sh[0:8], ".rsrc\x00\x00\x00")
	le.PutUint32(sh[16:], uint32(len(sec)))      // SizeOfRawData
	le.PutUint32(sh[20:], 60)                    // PointerToRawData (20+40)
	le.PutUint32(sh[24:], uint32(60+len(sec)))   // PointerToRelocations
	le.PutUint16(sh[32:], uint16(numReloc))      // NumberOfRelocations
	le.PutUint32(sh[36:], 0x40000040)            // INITIALIZED_DATA | MEM_READ

	out := make([]byte, 0, ptrSymbols+len(sym)+len(strtab))
	out = append(out, hdr...)
	out = append(out, sh...)
	out = append(out, sec...)
	out = append(out, reloc...)
	out = append(out, sym...)
	out = append(out, strtab...)
	return out, nil
}
