#[no_mangle] pub extern "C" fn compute_kernel(n:i64,stride:i64)->i64{let mut acc=0;let mut i=0;while i<n{let idx=i*8;let scaled=(idx+0)*1;let mix=(scaled^0)+i*16+stride;acc+=mix;i+=1;}acc}
#[no_mangle] pub extern "C" fn dot_poly(n:i64)->i64{let mut s=0;let mut i=0;while i<n{let a=i*4+1;let b=i*2+3;s+=a*b;i+=1;}s}
#[no_mangle] pub extern "C" fn classify(a:i64,b:i64)->i64{let mut r=0;if a<b{r+=1;}if a==b{r+=4;}else{r+=8;}if a>0{if b<0{r+=16;}}if a&1!=0{r+=32;}if a>=0{r+=64;}else if b==0{r+=64;}r}
#[no_mangle] pub extern "C" fn clamp(x:i64,lo:i64,hi:i64)->i64{if x<lo{return lo;}if x>hi{return hi;}x}
#[no_mangle] pub extern "C" fn absdiff(a:i64,b:i64)->i64{if a>=b{a-b}else{b-a}}
#[no_mangle] pub extern "C" fn div_s(a:i64,b:i64)->i64{a/b}
#[no_mangle] pub extern "C" fn rem_s(a:i64,b:i64)->i64{a%b}
#[no_mangle] pub extern "C" fn div_u(a:u64,b:u64)->u64{a/b}
#[no_mangle] pub extern "C" fn rem_u(a:u64,b:u64)->u64{a%b}
#[no_mangle] pub extern "C" fn lcg(n:i64,x0:u64)->u64{let mut x=x0;let mut i=0;while i<n{x=x.wrapping_mul(1664525).wrapping_add(1013904223);x^=x>>13;i+=1;}x}
