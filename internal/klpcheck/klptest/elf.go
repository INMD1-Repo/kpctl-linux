// 이 파일: 컴파일러 없이 메타데이터 검사 전용 x86-64 ELF 시험 모듈을 만듭니다.

// Package klptest는 검사기의 메타데이터 시험용 ELF를 생성합니다. 생성한 파일을 커널에 로드하면 안 됩니다.
package klptest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"strings"
)

// Options는 시험 모듈에 넣을 메타데이터, 패치 객체 목록과 재배치 구성을 지정합니다.
type Options struct {
	Modinfo       string
	Object        string // relocation object; default rxrpc
	ListedObject  string // declared patch object; default rxrpc
	Kpatch        bool
	Ftrace        string // __mcount_loc or __patchable_function_entries
	LivepatchName string // .klp.sym.<object>.<name>,<sympos>
	LivepatchSize uint64
}

// Modinfo는 시험 모듈에 대상 커널과 모듈명을 기록합니다.
func Modinfo(name, kernel string) string {
	return "name=" + name + "\x00livepatch=Y\x00vermagic=" + kernel + " SMP modversions\x00"
}

type section struct {
	name string
	hdr  elf.Section64
	data []byte
}

func encode(v any) []byte {
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// Module은 컴파일러 없이 심볼·섹션·패치 객체와 재배치를 담은 x86-64 ELF 검사 데이터를 만듭니다.
func Module(opts Options) []byte {
	if opts.Object == "" {
		opts.Object = "rxrpc"
	}
	if opts.ListedObject == "" {
		opts.ListedObject = "rxrpc"
	}
	sections := []section{{}}
	add := func(name string, typ elf.SectionType, flags elf.SectionFlag, data []byte) uint16 {
		sections = append(sections, section{name, elf.Section64{Type: uint32(typ), Flags: uint64(flags), Addralign: 8}, data})
		return uint16(len(sections) - 1)
	}
	if opts.Modinfo != "" {
		add(".modinfo", elf.SHT_PROGBITS, elf.SHF_ALLOC, []byte(opts.Modinfo))
		module := make([]byte, 80)
		for _, entry := range strings.Split(opts.Modinfo, "\x00") {
			if name, ok := strings.CutPrefix(entry, "name="); ok {
				copy(module[24:], name)
				break
			}
		}
		add(".gnu.linkonce.this_module", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_WRITE, module)
	}
	if opts.LivepatchName == "" {
		opts.LivepatchName = ".klp.sym.rxrpc.original,0"
	}
	strtab := add(".strtab", elf.SHT_STRTAB, 0, []byte("\x00"+opts.LivepatchName+"\x00"))
	symtab := add(".symtab", elf.SHT_SYMTAB, 0, nil)
	text := add(".text", elf.SHT_PROGBITS, elf.SHF_ALLOC|elf.SHF_EXECINSTR, make([]byte, 16))
	stringsName, objectsName := ".rodata", ".init.klp_objects"
	objectsSize := 32
	if opts.Kpatch {
		stringsName, objectsName, objectsSize = ".kpatch.strings", ".kpatch.funcs", 56
	}
	strs := add(stringsName, elf.SHT_PROGBITS, elf.SHF_ALLOC, []byte(opts.ListedObject+"\x00"))
	funcs := add(".init.klp_funcs", elf.SHT_PROGBITS, elf.SHF_ALLOC, make([]byte, 24))
	objects := add(objectsName, elf.SHT_PROGBITS, elf.SHF_ALLOC, make([]byte, objectsSize))
	rela := func(name string, target uint16, flags elf.SectionFlag, entries ...elf.Rela64) {
		i := add(name, elf.SHT_RELA, flags|elf.SHF_INFO_LINK, encode(entries))
		sections[i].hdr.Link, sections[i].hdr.Info, sections[i].hdr.Entsize = uint32(symtab), uint32(target), 24
	}
	if opts.Kpatch {
		rela(".rela"+objectsName, objects, 0, elf.Rela64{Off: 48, Info: uint64(2)<<32 | uint64(elf.R_X86_64_64)})
	} else {
		entries := []elf.Rela64{{Off: 8, Info: uint64(3)<<32 | uint64(elf.R_X86_64_64)}}
		if opts.ListedObject != "vmlinux" {
			entries = append(entries, elf.Rela64{Info: uint64(2)<<32 | uint64(elf.R_X86_64_64)})
		}
		rela(".rela"+objectsName, objects, 0, entries...)
	}
	rela(".klp.rela."+opts.Object+"..text", text, elf.SHF_ALLOC|0x00100000, elf.Rela64{Info: uint64(4)<<32 | uint64(elf.R_X86_64_64)})
	// Plain .rela.text references to livepatch symbols are valid native output.
	rela(".rela.text", text, 0, elf.Rela64{Info: uint64(4)<<32 | uint64(elf.R_X86_64_64)})
	if opts.Ftrace != "" {
		target := add(opts.Ftrace, elf.SHT_PROGBITS, elf.SHF_ALLOC, make([]byte, 8))
		rela(".rela"+opts.Ftrace, target, 0, elf.Rela64{Info: uint64(4)<<32 | uint64(elf.R_X86_64_64)})
	}
	sections[symtab].data = encode([]elf.Sym64{
		{},
		{Info: byte(elf.STT_SECTION), Shndx: text},
		{Info: byte(elf.STT_SECTION), Shndx: strs},
		{Info: byte(elf.STT_SECTION), Shndx: funcs},
		{Name: 1, Info: byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_NOTYPE), Shndx: 0xff20, Size: opts.LivepatchSize},
	})
	sections[symtab].hdr.Link, sections[symtab].hdr.Info, sections[symtab].hdr.Entsize = uint32(strtab), 4, 24
	shstrtab := add(".shstrtab", elf.SHT_STRTAB, 0, nil)
	return encodeModule(sections, shstrtab)
}

// encodeModule은 섹션 이름과 배치를 확정한 뒤 ELF 헤더와 데이터를 직렬화합니다.
func encodeModule(sections []section, shstrtab uint16) []byte {
	names := []byte{0}
	for i := 1; i < len(sections); i++ {
		sections[i].hdr.Name = uint32(len(names))
		names = append(names, sections[i].name...)
		names = append(names, 0)
	}
	sections[shstrtab].data = names
	var out bytes.Buffer
	out.Write(make([]byte, 64))
	for i := 1; i < len(sections); i++ {
		for out.Len()%8 != 0 {
			out.WriteByte(0)
		}
		sections[i].hdr.Off, sections[i].hdr.Size = uint64(out.Len()), uint64(len(sections[i].data))
		out.Write(sections[i].data)
	}
	for out.Len()%8 != 0 {
		out.WriteByte(0)
	}
	head := elf.Header64{Type: uint16(elf.ET_REL), Machine: uint16(elf.EM_X86_64), Version: 1, Shoff: uint64(out.Len()), Ehsize: 64, Shentsize: 64, Shnum: uint16(len(sections)), Shstrndx: shstrtab}
	copy(head.Ident[:], []byte{'\x7f', 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1})
	for _, s := range sections {
		out.Write(encode(s.hdr))
	}
	data := out.Bytes()
	copy(data[:64], encode(head))
	return data
}
