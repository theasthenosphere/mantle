import os,pathlib,subprocess,json,random
P=pathlib.Path(__file__).resolve().parent
env=dict(os.environ);env.pop('FZF_DEFAULT_OPTS',None);env.pop('FZF_DEFAULT_OPTS_FILE',None);env.pop('FZF_DEFAULT_COMMAND',None)
pools=[
["Alpha/Beta","ab","a-b","a__b","axxb","xab","aB","alpha beta","Beta Alpha","bar","file2","FooFile","README","readme","README.md"],
["Café","Cafe","École","ÉCOLE","Åé","Aé","ＡＢ","Kelvin","Kelvin","日本語","東京駅","🙂a","a🙂","a🙂b🙂","中文a","mañana"],
["src/main.go","src/matcher.go","src/algo/algo.go","src/util/chars.go","main.txt","test/main.go","GoMain","gom","AB12","src/client.go","server.go"],
]
queries=[["ab","AB","a","ff","foo","readme",""],["ca","é","e","ae","k","ab","日","🙂","a",""],["sm","go","M","src","12","cl",""]]
results=[]
for pool,qs in zip(pools,queries):
    for q in qs:
      for sensitive in [False,True]:
        for norm in [False,True]:
          flags=4+int(sensitive)+2*int(norm)
          args=[str(P/'fzf'),'--algo=v1','--filter='+q,'--no-extended','--scheme=default','--tiebreak=index','--no-ignore-case' if sensitive else '--ignore-case']
          if not norm:args+=['--literal']
          c=subprocess.run(args,input=('\n'.join(pool)+'\n').encode(),capture_output=True,cwd=P,env=env,timeout=5)
          ranks=[]
          for i,t in enumerate(pool):
            (P/'case.txt').write_bytes((chr(48+flags+8)+'\n'+q+'\n'+t).encode())
            n=subprocess.run([str(P/'native')],capture_output=True,cwd=P,timeout=3)
            assert n.returncode==0
            a,b,s=map(int,n.stdout.decode().splitlines()[0].split())
            if a>=0:ranks.append((s,i,t))
          actual=c.stdout.decode().splitlines()
          predicted=[t for s,i,t in sorted(ranks,key=lambda r:(-r[0],r[1]))]
          results.append({'q':q,'flags':flags,'pool':pool,'cli_rc':c.returncode,'cli_stderr':c.stderr.decode(),'cli':actual,'native_score_sort':predicted,'match':actual==predicted})
(P/'rank-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2)+'\n')
bad=[x for x in results if not x['match']];(P/'rank-mismatches.json').write_text(json.dumps(bad,ensure_ascii=False,indent=2)+'\n')
print('rank',len(results)-len(bad),len(results))
if bad:print(json.dumps(bad[:2],ensure_ascii=False,indent=2))
