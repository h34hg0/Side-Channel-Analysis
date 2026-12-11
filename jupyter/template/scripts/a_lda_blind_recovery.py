# -*- coding: utf-8 -*-
# 정직한 A-LDA standalone 복구: 교차키 pooled-cov LDA 템플릿, 눈먼 POI(프로파일 클래스 상관), 눈먼 argmax 공격.
import sys, time, glob
from pathlib import Path
import numpy as np

ROOT = Path(__file__).resolve().parents[3]   # .../Side-Channel-Analysis
TRACES = ROOT / "traces"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mlkem_helpers as H

Q = H.Q; mrv = H.mrv; HW = H.HW16_TABLE; ntt = H.ntt
shat_from_dk = H.shat_from_dk; bhat_from_ct = H.bhat_from_ct

t0=time.time()
A=np.load(sorted(glob.glob(str(TRACES / "mlkem768-clean-O3-basemul-multikey-*.npz")))[-1],allow_pickle=False)
T=A["traces"].astype(np.float32); kid=A["key_id"].astype(int); ct=A["ct"]; DK=A["dk"]
KN=DK.shape[0]; print(f"multikey: {T.shape} keys={KN}",flush=True)
# per-key 진짜 shat, per-trace bhat
shat_key=np.array([shat_from_dk(DK[k].tobytes()) for k in range(KN)])      # (KN,3,256) 0..q-1
bhat=np.array([bhat_from_ct(bytes(c)) for c in ct])                         # (Ntr,3,256)
G=np.arange(Q)
NA=200  # 키당 공격 파형 수

def build_templates(prof_keys):
    sel=np.isin(kid,prof_keys); Tp=T[sel].astype(np.float64); bp=bhat[sel]; kp=kid[sel]
    fcP=Tp-Tp.mean(0); fnP=np.sqrt((fcP**2).sum(0))+1e-9
    MODEL={}
    for V in range(3):
        for c in range(256):
            bi=c if c%2==1 else c+1
            sh=shat_key[kp,V,c]                      # 각 프로파일 트레이스 자기 키의 shat (교차키 라벨)
            cls=HW[mrv((sh*bp[:,V,bi]).astype(np.int64)).astype(np.uint16)]
            hc=cls.astype(float)-cls.mean(); corr=(hc@fcP)/((np.sqrt((hc**2).sum())+1e-9)*fnP)
            order=np.argsort(-np.abs(corr)); pois=[]
            for p in order:
                if all(abs(p-q)>=3 for q in pois): pois.append(int(p))
                if len(pois)==3: break
            pois=np.array(pois); Xp=Tp[:,pois]; mu=np.tile(Xp.mean(0),(17,1))
            for h in range(17):
                m=cls==h
                if m.sum()>=3: mu[h]=Xp[m].mean(0)
            P=np.linalg.inv(np.cov((Xp-mu[cls]).T)+1.0*np.eye(len(pois)))
            MODEL[(V,c)]=(bi,pois,2*(mu@P),np.einsum('hk,hk->h',mu@P,mu))
    return MODEL

def attack_key(MODEL, ki):
    sel=np.where(kid==ki)[0][:NA]; tr=T[sel].astype(np.float64); ba=bhat[sel]; nrec=0
    for V in range(3):
        for c in range(256):
            bi,pois,aP,qP=MODEL[(V,c)]
            S=(tr[:,pois]@aP.T)-qP[None,:]               # (NA,17)
            bb=ba[:,V,bi].astype(np.int64)
            hwg=HW[mrv(G[:,None]*bb[None,:]).astype(np.uint16)]   # (Q,NA)
            L=S[np.arange(len(sel))[None,:],hwg].sum(1)          # (Q,)  눈먼 점수
            if int(np.argmax(L))==int(shat_key[ki,V,c])%Q: nrec+=1
    return nrec

folds=[(np.array([0,1,2,3,4]),np.array([5,6,7,8,9])),
       (np.array([5,6,7,8,9]),np.array([0,1,2,3,4]))]
results={}
for pf,af in folds:
    print(f"\n[fold] profile {pf.tolist()} -> attack {af.tolist()}  (build...)",flush=True)
    MODEL=build_templates(pf); print(f"  templates built {time.time()-t0:.0f}s",flush=True)
    for ki in af:
        r=attack_key(MODEL,int(ki)); results[int(ki)]=r
        print(f"  key {ki}: {r}/768 recovered   ({time.time()-t0:.0f}s)",flush=True)
allr=np.array([results[k] for k in range(KN)])
print(f"\n=== 정직한 교차키 LDA (눈먼) 결과: NA={NA} ===")
print("키별:",allr.tolist())
print(f"평균 {allr.mean():.1f}/768  (최소 {allr.min()}, 최대 {allr.max()})  per-poly 평균 {allr.mean()/3:.1f}/256")
print(f"done {time.time()-t0:.0f}s")
