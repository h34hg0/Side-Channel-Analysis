# FINAL multi-key A+C fusion: A profile(old,cross-key), C profile(new 15,cross-key), 10 attack keys, matched budgets, bootstrap.
import numpy as np, sys, time, itertools, json, glob
from pathlib import Path
from scipy.stats import ttest_ind
from collections import Counter

ROOT = Path(__file__).resolve().parents[3]   # .../Side-Channel-Analysis
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mlkem_helpers as H   # Q, QINV, barrett_reduce, ntt, mrv, HW16_TABLE, shat_from_dk, bhat_from_ct

Q = H.Q; QINV = H.QINV; barrett_reduce = H.barrett_reduce; ntt = H.ntt
mrv = H.mrv; HW = H.HW16_TABLE; shat_from_dk = H.shat_from_dk; bhat_from_ct = H.bhat_from_ct
base = str(ROOT / "traces") + "/"
t0=time.time()
VALUES=np.array([-2,-1,0,1,2]); G=np.arange(Q); val_idx={int(v):k for k,v in enumerate(VALUES)}
M=np.zeros((256,256),np.int64)
for i in range(256):
    e=[0]*256; e[i]=1; M[:,i]=np.array([barrett_reduce(x) for x in ntt(e)])%Q
def matinv_modq(Mx,q):
    n=Mx.shape[0]; Aa=np.concatenate([Mx%q,np.eye(n,dtype=np.int64)],1)%q
    for col in range(n):
        piv=next(r for r in range(col,n) if Aa[r,col]%q!=0); Aa[[col,piv]]=Aa[[piv,col]]
        Aa[col]=(Aa[col]*pow(int(Aa[col,col]),q-2,q))%q
        for r in range(n):
            if r!=col and Aa[r,col]: Aa[r]=(Aa[r]-Aa[r,col]*Aa[col])%q
    return Aa[:,n:]%q
Minv=matinv_modq(M,Q); center=lambda x:((x+Q//2)%Q)-Q//2

# ---- A model from OLD cross-key profile ----
dp=np.load(base+"mlkem768-clean-O3-basemul-profile-20261215-143728.npz",allow_pickle=False)
Tp=dp['traces'].astype(float); ctp=dp['ct']; dkp=dp['dk'].tobytes()
shat_p=np.array(shat_from_dk(dkp)); bp=np.array([bhat_from_ct(bytes(c)) for c in ctp])
fcP=Tp-Tp.mean(0); fnP=np.sqrt((fcP**2).sum(0))+1e-9; V=0
AMODEL=[]
for c in range(256):
    bi=c if c%2==1 else c+1; cls=HW[mrv(shat_p[V,c]*bp[:,V,bi]).astype(np.uint16)]
    hc=cls.astype(float)-cls.mean(); corr=(hc@fcP)/((np.sqrt((hc**2).sum())+1e-9)*fnP)
    order=np.argsort(-np.abs(corr)); pois=[]
    for p in order:
        if all(abs(p-q)>=3 for q in pois): pois.append(int(p))
        if len(pois)==3: break
    pois=np.array(pois); Xp=Tp[:,pois]; mu=np.tile(Xp.mean(0),(17,1))
    for h in range(17):
        s=cls==h
        if s.sum()>=3: mu[h]=Xp[s].mean(0)
    P=np.linalg.inv(np.cov((Xp-mu[cls]).T)+1.0*np.eye(len(pois)))
    AMODEL.append((bi,pois,2*(mu@P),np.einsum('hk,hk->h',mu@P,mu)))
print(f"A model built {time.time()-t0:.0f}s",flush=True)

# ---- C template from NEW 15 profile (200 keys, same build as attack) ----
P=np.load(sorted(glob.glob(base+"mlkem768-clean-O3-cfrommsg-mkprofile-*.npz"))[-1],allow_pickle=False)
pw=P['waves'].astype(float); pq=P['query_id'].astype(int); pb=P['msg_bits'].astype(int); ps0=P['s0_coeffs'].astype(int); pk=P['key_id'].astype(int)
nq=P['query_schedule'].shape[0]
CPOI=np.full((256,nq),-1); mu0=np.full((256,nq),np.nan); mu1=np.full((256,nq),np.nan); sd=np.full((256,nq),1.0)
for qi in range(nq):
    m=pq==qi; W=pw[m]; B=pb[m]
    for i in range(256):
        b=B[:,i]
        if b.sum()<5 or (1-b).sum()<5: continue
        t=ttest_ind(W[b==1],W[b==0],axis=0,equal_var=False,nan_policy='omit').statistic
        p=int(np.nanargmax(np.abs(t))); CPOI[i,qi]=p; f=W[:,p]
        mu0[i,qi]=f[b==0].mean(); mu1[i,qi]=f[b==1].mean(); sd[i,qi]=max(np.sqrt(0.5*(f[b==0].var()+f[b==1].var())),1e-6)
sig={}
for i in range(256):
    for v in VALUES:
        pats=[]
        for k in np.unique(pk):
            if ps0[k,i]!=v: continue
            rr=[np.where((pk==k)&(pq==qq))[0] for qq in range(nq)]
            if any(len(x)==0 for x in rr): continue
            pats.append(tuple(int(pb[rr[qq][0],i]) for qq in range(nq)))
        if pats: sig[(i,int(v))]=Counter(pats).most_common(1)[0][0]
print(f"C template built {time.time()-t0:.0f}s",flush=True)

# ---- attack data ----
A=np.load(sorted(glob.glob(base+"mlkem768-clean-O3-basemul-multikey-*.npz"))[-1],allow_pickle=False)
At=A['traces']; Ak=A['key_id'].astype(int); Act=A['ct']; Adk=A['dk']
BA_ALL=np.array([bhat_from_ct(bytes(c)) for c in Act])
C=np.load(sorted(glob.glob(base+"mlkem768-clean-O3-cfrommsg-multikey-2*.npz"))[-1],allow_pickle=False)
Cw=C['waves'].astype(float); Ck=C['key_id'].astype(int); Cq=C['query_id'].astype(int); Cr=C['rep_id'].astype(int); Cs0=C['s0_coeffs'].astype(int)
KN=Cs0.shape[0]
def logL_A_key(ki, idx):
    sel=np.where(Ak==ki)[0][idx]; tr=At[sel].astype(float); ba=BA_ALL[sel]; L=np.zeros((256,Q))
    for c in range(256):
        bi,pois,aP,qP=AMODEL[c]; S=(tr[:,pois]@aP.T)-qP[None,:]
        bb=ba[:,V,bi].astype(np.int64); hwg=HW[mrv(G[:,None]*bb[None,:]).astype(np.uint16)]
        out=np.empty((Q,len(idx)))
        for t in range(len(idx)): out[:,t]=S[t,hwg[:,t]]
        L[c]=out.sum(1)
    return L
def logL_C_key(ki, reps):
    sel=(Ck==ki); w=Cw[sel]; q=Cq[sel]; r=Cr[sel]
    favg=np.full((256,nq),np.nan)
    for i in range(256):
        for qi in range(nq):
            if CPOI[i,qi]<0: continue
            rows=np.where((q==qi)&np.isin(r,reps))[0]
            if len(rows): favg[i,qi]=w[rows,CPOI[i,qi]].mean()
    L=np.full((256,5),-60.0)
    for i in range(256):
        lp1=np.full(nq,-np.log(2)); lp0=np.full(nq,-np.log(2))
        for qi in range(nq):
            if CPOI[i,qi]<0 or np.isnan(favg[i,qi]): continue
            s=sd[i,qi]; l1=-0.5*((favg[i,qi]-mu1[i,qi])/s)**2; l0=-0.5*((favg[i,qi]-mu0[i,qi])/s)**2
            mx=max(l1,l0); Zt=np.log(np.exp(l1-mx)+np.exp(l0-mx))+mx; lp1[qi]=l1-Zt; lp0[qi]=l0-Zt
        for vi,v in enumerate(VALUES):
            if (i,int(v)) in sig: L[i,vi]=sum(lp1[qi] if sig[(i,int(v))][qi]==1 else lp0[qi] for qi in range(nq))
    return L
def enum_fuse(LC,LA,alpha,topk,maxc,s0true):
    srt=np.argsort(-LC,1); c_hard=VALUES[srt[:,0]]
    margin=LC[np.arange(256),srt[:,0]]-LC[np.arange(256),srt[:,1]]
    U=np.argsort(margin)[:maxc]; cand=[VALUES[srt[i,:topk]] for i in U]
    base_sh=(M@c_hard)%Q; combos=list(itertools.product(*[range(topk)]*len(U)))
    deltas=np.zeros((len(combos),len(U)),int); Cadd=np.zeros(len(combos))
    for rr,cmb in enumerate(combos):
        for jj,ch in enumerate(cmb):
            v=int(cand[jj][ch]); deltas[rr,jj]=v-int(c_hard[U[jj]]); Cadd[rr]+=LC[U[jj],val_idx[v]]-LC[U[jj],val_idx[int(c_hard[U[jj]])]]
    sh_all=(base_sh[None,:]+(deltas@M[:,U].T))%Q
    J=(LC[np.arange(256),srt[:,0]].sum()+Cadd)+alpha*LA[np.arange(256)[None,:],sh_all].sum(1)
    best=int(np.argmax(J)); s0=c_hard.copy()
    for jj,ch in enumerate(combos[best]): s0[U[jj]]=int(cand[jj][ch])
    return int((s0==s0true).sum())

rng=np.random.default_rng(7); reps_all=np.unique(Cr); NA_tot=200
BUD=[(16,48),(20,60),(24,72),(30,90)]; DRAWS=4
agg={NB:{"gain":[],"full":0,"cbase":[]} for (_,NB) in BUD}
print("key|bud| C-alone | fusion | gain",flush=True)
for ki in range(KN):
    s0true=Cs0[ki]
    for (Rsub,NB) in BUD:
        cs=[]; fs=[]
        for _ in range(DRAWS):
            idx=rng.choice(NA_tot,NB,replace=False); reps=rng.choice(reps_all,Rsub,replace=False)
            LA=logL_A_key(ki,idx); LC=logL_C_key(ki,reps)
            c=int((VALUES[np.argmax(LC,1)]==s0true).sum())
            f=max(enum_fuse(LC,LA,a,tk,mc,s0true) for a in [0.2,0.5,1.0] for (tk,mc) in [(2,17),(3,10)])
            cs.append(c); fs.append(f)
        g=np.mean(fs)-np.mean(cs); agg[NB]["gain"].append(g); agg[NB]["full"]+=sum(x==256 for x in fs); agg[NB]["cbase"].append(np.mean(cs))
        print(f"{ki:2d}|{NB:3d}| {np.mean(cs):5.1f} | {np.mean(fs):5.1f} | {g:+.2f}",flush=True)
print(f"\n=== AGGREGATE over {KN} keys x {DRAWS} draws ===")
summ={}
for (_,NB) in BUD:
    g=np.array(agg[NB]["gain"])
    summ[NB]={"mean_gain":float(g.mean()),"std":float(g.std()),"keys_positive":int((g>0).sum()),
              "mean_Calone":float(np.mean(agg[NB]["cbase"])),"full256_hits":agg[NB]["full"],"total":KN*DRAWS}
    print(f"N={NB:3d}: C-alone {np.mean(agg[NB]['cbase']):5.1f} | mean gain {g.mean():+.2f} (std {g.std():.2f}) | "
          f"+gain {int((g>0).sum())}/{KN} keys | 256-hits {agg[NB]['full']}/{KN*DRAWS}")
json.dump(summ,open(base+"result-fusion-A+B-multikey.json","w"),indent=1)
print(f"saved FINAL  {time.time()-t0:.0f}s")
