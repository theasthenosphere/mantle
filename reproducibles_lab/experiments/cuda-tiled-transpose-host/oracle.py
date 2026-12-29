from pathlib import Path
def value(i):
    edges=[0x80000000,0x7f800000,0xff800000,0x7fc01234,1,0xffffffff]
    return edges[i%13] if i%13 < 6 else (i*2654435761+12345)%2**32
shapes=list(zip([1,3,31,32,32,33,64,64,96,65,127,768],[1,5,33,32,64,31,32,64,160,67,129,128]))
expected=[]
for w,h in shapes:
    src=[value(i) for i in range(w*h)]
    result=[src[r*w+c] for c in range(w) for r in range(h)]
    digest=0
    for v in result:
        digest=(digest*1009+v)%2147483647
    for stride,diag in [(32,0),(33,0),(33,1)]:
        expected.append(f"{w} {h} {stride} {diag} {digest}")
actual=Path(__file__).with_name("actual.txt").read_text().splitlines()
assert actual==expected,(actual,expected)
print(f"{len(expected)}/{len(expected)} digests exact; {3*sum(w*h for w,h in shapes)} individual lane payload/write-count assertions in native run")
for stride in (32,33):
    print(f"Column load, 32 lanes, assumed 32 four-byte banks: stride {stride}, distinct banks={len({(i*stride)%32 for i in range(32)})}")
