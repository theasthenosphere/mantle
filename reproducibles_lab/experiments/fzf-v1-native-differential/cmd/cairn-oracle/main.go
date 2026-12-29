package main
import ("os";"fmt";"unicode";"strings";"encoding/binary";"github.com/junegunn/fzf/src/algo";"github.com/junegunn/fzf/src/util")
func class(c rune) uint32 {
 if c<128 {
  if c>='a'&&c<='z' {return 3}; if c>='A'&&c<='Z' {return 4}; if c>='0'&&c<='9' {return 6}
  if strings.ContainsRune(" \t\n\v\f\r",c) {return 0}; if strings.ContainsRune("/,:;|",c) {return 2};return 1
 }
 if unicode.IsLower(c) {return 3}; if unicode.IsUpper(c) {return 4};if unicode.IsNumber(c) {return 6};if unicode.IsLetter(c) {return 5};if unicode.IsSpace(c) {return 0};return 1
}
type entry struct {Class uint32; Low uint32; Norm uint32}
func data(c rune) entry {return entry{class(c),uint32(unicode.ToLower(c)-c+0x110000),uint32(algo.NormalizeRunes([]rune{c})[0]-c+0x110000)}}
func main() {
 algo.Init("default")
 if len(os.Args)>1 && os.Args[1]=="table" {
 f,e:=os.Create("unicode.bin");if e!=nil {panic(e)};defer f.Close()
 old:=entry{999,999,999}
 for c:=rune(0);c<=unicode.MaxRune;c++ { v:=data(c);if v!=old {binary.Write(f,binary.LittleEndian,uint32(c));binary.Write(f,binary.LittleEndian,v);old=v} };return
 }
 b,e:=os.ReadFile("case.txt");if e!=nil {panic(e)}
 flags:=b[0]-'0';parts:=strings.SplitN(string(b[2:]),"\n",2)
 pattern:=[]rune(parts[0]); if flags&1==0 {for i,c:=range pattern {pattern[i]=unicode.ToLower(c)}};if flags&2!=0 {pattern=algo.NormalizeRunes(pattern)}
 chars:=util.ToChars([]byte(parts[1]))
 r,p:=algo.FuzzyMatchV1(flags&1!=0,flags&2!=0,flags&4!=0,&chars,pattern,true,nil)
 fmt.Printf("%d %d %d\n",r.Start,r.End,r.Score);if p!=nil {for _,i:=range *p {fmt.Println(i)}}
}
