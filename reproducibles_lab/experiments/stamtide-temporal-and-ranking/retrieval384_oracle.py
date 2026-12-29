import numpy as np
import json, pathlib, sys
def vector(seed):
    s=seed; arr=[]
    for _ in range(384):
        s=(s*48271)%2147483647; arr.append(s%2001-1000)
    a=np.array(arr,dtype=np.float64)
    return (a/np.sqrt(a@a)).astype(np.float32)
emb=np.stack([vector(i+1001) for i in range(32)])
lines=pathlib.Path(sys.argv[1]).read_text().splitlines()
assert len(lines)==160, len(lines)
scores=[]
for q in range(8):
    sims=emb@vector(2001+q)
    for mode,at,live in [('current',21,True),('history',5,False)]:
        rows=[]
        for i in np.argsort(-sims):
            i=int(i)
            vf=15 if i%3==0 else 1;vt=14 if i%4==0 else 0
            if at<vf or (vt and at>vt) or (live and i%5==0):continue
            rows.append((i,float(sims[i])))
            if len(rows)==5:break
        for i,score in rows:
            # Native output uses two lines per hit.
            idx=2*len(scores)
            got_id=int(lines[idx]);got_score=float(lines[idx+1])
            scores.append(dict(query=q,mode=mode,expected_id=i,actual_id=got_id,expected_score=score,actual_score=got_score,abs_error=abs(score-got_score),rank_match=i==got_id))
print('rank matches',sum(x['rank_match'] for x in scores),'/',len(scores))
print('max score abs error',max(x['abs_error'] for x in scores))
pathlib.Path('retrieval384-results.json').write_text(json.dumps(scores,indent=2))
assert all(x['rank_match'] and x['abs_error']<2e-6 for x in scores)
