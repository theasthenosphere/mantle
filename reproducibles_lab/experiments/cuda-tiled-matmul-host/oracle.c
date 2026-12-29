#include <stdio.h>
#include <stdlib.h>
static int av(int i,int p) {if(p==0)return 4;if(p==2&&i%7!=0)return 0;if(p==3)return (i%2)*16-8;return (i*13+p*7)%29-14;}
static int bv(int i,int p) {if(p==0)return 2;if(p==2&&i%5!=0)return 0;if(p==3)return 8;return (i*17+p*11)%31-15;}
int main(void){int m,k,n,t,p,id;while(scanf("%d%d%d%d%d%d",&m,&k,&n,&t,&p,&id)==6){printf("CASE %d\n",id);for(int row=0;row<m;row++)for(int col=0;col<n;col++){float s=0;for(int q=0;q<k;q++)s+=(av(row*k+q,p)/4.0f)*(bv(q*n+col,p)/4.0f);printf("%d 1\n",(int)(s*16.0f));}}return 0;}
