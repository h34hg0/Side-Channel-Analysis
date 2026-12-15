# ML-KEM-768 A/B 템플릿 공격 노트북

A(`basemul`, NTT 도메인)와 B(`poly_frommsg`, FO 재암호화·원 도메인)의 파형 수집·템플릿 분석 코드다. CPA 실험은 `../cpa/`에 따로 있다.

원고의 다중 키 융합 결과는 A N파형 + B N파형(총 2N)과 B 단독 N파형을 비교하고, 참값으로 여섯 설정 중 최선을 고른 *oracle-assisted* 결과다. **동일 총예산의 blind 융합 효과**를 증명하거나 반증한 결과는 아니다. `course/06`은 별도 동일 총예산 재분석이며 Git에서 제외된 `traces/equal-total-reanalysis/aggregate_results.json`이 필요하다.

## 공부용으로 왔다면: `course/`부터 읽어라
`course/00`~`06`은 개념 설명과 실행 셀을 엮은 학습용 노트북이다. 저장된 NPZ가 필요하고,
`course/06`은 별도 로컬 재분석 JSON도 요구한다. 보드 캡처(`capture/`)는 다시 실행하지 않아도
기존 데이터를 읽을 수 있지만, 데이터가 없는 공개 클론에서는 전체 재현이 불가능하다.

| # | 노트북 | 배운다 |
|---|---|---|
| 00 | `course/00-overview-and-threat-model.ipynb` | 위협 모델, 데이터 인벤토리 |
| 01 | `course/01-ntt-and-basemul-model.ipynb` | 복호 흐름, NTT 행렬 M과 역행렬, Montgomery 축소 |
| 02 | `course/02-A-template-attack.ipynb` | A(basemul) LDA 템플릿 학습·공격 (실행: 10/10키 256/256 복구) |
| 03 | `course/03-B-template-attack.ipynb` | B(poly_frommsg) 비트 템플릿 학습·공격 (실행: 평균 253.3/256) |
| 04 | `course/04-ntt-bridge-and-hard-decision.ipynb` | NTT로 두 도메인을 잇는 법, hard 결정 오차의 패리티 전파(128/256) |
| 05 | `course/05-AB-fusion-objective.ipynb` | 결합 목적함수 J(s), 스모크 테스트 + 저장된 전체 Table 1 |
| 06 | `course/06-equal-budget-and-conclusions.ipynb` | 동일 총예산 재분석, 결론·한계 |

## 명칭
논문 표기상 두 누출점을 **A·B**로 부른다.
- **A** = `polyvec_basemul_acc_montgomery` (NTT 도메인)
- **B** = `poly_frommsg` (원 도메인, FO 재암호화) — 파일/NPZ 내부의 `cfrommsg`는 **점 B**의 캡처 경로다. 펌웨어 빌드 플래그는 `TRIGGER_B`.

> 기존 NPZ는 구 펌웨어로 수집된 기록이다. 예전 `trigger_bits=4`는 당시의 C(`poly_frommsg`)였고, 새 빌드의 `trigger_bits=2`는 B(`poly_frommsg`)다. 과거 데이터를 새 비트 의미로 덮어 해석하지 말고, 프로파일/공격 파형의 펌웨어가 같아야 하는 실험은 새 빌드로 함께 다시 수집한다.

## 측정 환경
- 대상: PQClean **clean** ML-KEM-768, `-O3`, CW308_STM32F4(**STM32F415**)
- 장비: ChipWhisperer-**Husky**, 동기 샘플링(`adc_mul=1`), 7.37 MHz
- 트리거: `crypto_kem_dec` 실행 경로에서 A(`indcpa_dec`)·B(`indcpa_enc`) 구간 분리 (`TRIGGER_A` / `TRIGGER_B`)
- **cross-key 원칙**: 템플릿 프로파일 키와 공격 키를 반드시 분리(과적합 방지). A는 프로파일(103224) vs 멀티키,
  B는 프로파일 200키 vs 공격 10키가 전부 다른 새 랜덤.

## 폴더 구조
```
template/
├── course/      학습용 강의 시퀀스 00~06 (06은 별도 로컬 재분석 JSON 필요)
├── capture/     하드웨어 캡처 노트북 (파형 → traces/*.npz; 데이터는 이미 수집됨, 재실행 불필요)
├── analysis/    원본 분석 노트북 (PDF/HTML은 로컬 생성물, Git 제외)
├── figures/     논문 그림 PNG
└── scripts/
    ├── mlkem_helpers.py   재사용 가능한 self-contained 헬퍼 (course/가 이것을 import) — 스크래치 의존성 없음
    ├── analyze_final.py   원본 융합 집계 스크립트 — mlkem_helpers.py를 상대경로로 import(스크래치 의존성 제거됨)
    └── a_lda_blind_recovery.py  원고 A 단독 2-fold 교차키 결과 생성 스크립트
```

## capture/ — 캡처 노트북 (→ NPZ)
| 노트북 | 역할 | 산출 NPZ(traces/) |
|---|---|---|
| `01-A-basemul-singlekey-profile.ipynb` | **A 단일키 프로파일**(1키 × 1000파형, TRIGGER_A 전용 빌드) — **course/02-A, 05의 A 프로파일 데이터 출처** | `*-basemul-profile-*.npz` |
| `02-B-cfrommsg-singlekey-profile.ipynb` | B 단일키 프로파일(200키) — **analysis/02 Fig.1의 데이터 출처** | `*-cfrommsg-profile-20261111-114006.npz` |
| `03-B-cfrommsg-singlekey-attack.ipynb` | B 단일키 공격 — **analysis/02 Fig.1의 데이터 출처** | `*-cfrommsg-attack-20261111-114519.npz` |
| `04-A-multikey-attack.ipynb` | **A 멀티키 10키×200** | `*-basemul-multikey-20261112-065334.npz` |
| `05-B-multikey-attack.ipynb` | **B 멀티키 공격 10키×90** | `*-cfrommsg-multikey-20261112-064347.npz` |
| `06-B-multikey-profile.ipynb` | **B 멀티키 프로파일 200키** | `*-cfrommsg-mkprofile-20261112-114433.npz` |

위 6개는 전부 **다른 산출물**을 만들므로 중복이 없다. 02·03은 "단일키"라는 이름 때문에 04·05와
헷갈리기 쉬운데, 그림 1(단일키 복구율 곡선)에만 쓰이고 04·05·06(멀티키 융합)과는 별개 데이터다.

## analysis/ — 분석 노트북
| 노트북 | 역할 | 산출 |
|---|---|---|
| `01-A-ntt-montgomery-model.ipynb` | A의 Montgomery 중간값/모델 검증 | — |
| `02-B-singlekey-recovery.ipynb` | B 단일키 복구율 곡선 | Fig. 1 |
| `03-multikey-fusion-analysis.ipynb` | **다중키 융합 집계·그림·표**(메인) | Fig. 1/2, Table 1/2 |

## figures/
| 파일 | 대응 |
|---|---|
| `fig1-single-point-recovery.png` | Fig. 1 (단일키 A/B 템플릿 복구) |
| `multikey-fusion-gain.png` | Fig. 2 (다중키 융합 이득, 평균±SEM) |

## scripts/
- `mlkem_helpers.py` — A/B 복원에 필요한 모든 산술(NTT, Montgomery/Barrett 축소, `shat_from_dk`,
  `bhat_from_ct`, 서명표 생성)을 담은 **외부 의존성 없는** 모듈. `course/`의 모든 노트북이 여기서 import한다.
- `analyze_final.py` — A LDA 모델 + B 200키 템플릿 + soft enumeration 융합을 10키×4 draw×4 예산으로 수행,
  `traces/result-fusion-A+B-multikey.json` 생성. **전체 실행 ~50분**. `mlkem_helpers.py`를 상대경로로
  import하므로 리포 어디에 두어도 동작 — 메커니즘만 보려면 자기완결 버전인
  `course/05-AB-fusion-objective.ipynb`를 보라.
- `a_lda_blind_recovery.py` — 원고의 A 단독 2-fold 교차키 결과(10키 평균 767.8/768) 생성 스크립트.

## 데이터 의존성
파형 NPZ(`traces/*.npz`, 수백 MB~GB)와 집계 JSON은 공개 저장소에 포함하지 않는다.
노트북은 각 디렉터리에서 실행하며 `../../../traces` 등 노트북 위치 기준 상대경로를 사용한다.
데이터가 없으면 전체 공격 결과를 재계산할 수 없다.

## 실행 순서 (재현하려면)
1. **캡처**: `capture/04`(A), `capture/05`(B 공격), `capture/06`(B 프로파일).
   각 실행 전 `analysis/03` §2의 **bit-TVLA |t|** 로 신호 건전성 확인(공격 ~15, 프로파일 ~6 at 200키).
   *재연결 후 측정 경로가 틀어지면 진폭이 정상이어도 bit-TVLA가 무너지므로 반드시 재확인.*
2. **집계**: `scripts/analyze_final.py` → `traces/result-fusion-A+B-multikey.json`.
3. **그림·표**: `analysis/03-multikey-fusion-analysis.ipynb` (§3 Fig.1, §4 Table 1, §5 Fig.2+Table 2).

## 산출 그림·표 요약
- **Fig. 1** 단일키 복구: A basemul 템플릿, B poly_frommsg 템플릿 vs 파형 수 (CPA 미포함).
- **Table 1** NTT hard-decision 취약성의 양방향 대칭(가역 M, 오차 시 ~50% 붕괴).
- **Fig. 2 / Table 2** 다중키 융합 결과: A+B 총 2N파형 vs B 단독 N파형, 참값 기반 설정 선택. 동일 총예산 blind 비교가 아니다.

## 범위 한정 (정직성)
- 복구 대상 = **PKE 비밀 다항식 벡터**. 확장 복호키의 거부 시드 `z`는 다루지 않는다.
- 두 누출점의 독립적인 복구 가능성을 보였지만, 현재 융합 비교에서 동일 예산 blind 이득은 확인하지 못했다.
  전 좌표 belief propagation(SASCA)은 미검증이다.
- 개별 공격 지점은 선행연구의 누출점을 참고했고, 이 저장소에서는 템플릿 파이프라인으로 분석했다(CPA는 별도 폴더).
- `course/`는 기존 결과를 설명하는 교육 콘텐츠다. `course/06`의 동일총예산 재분석은 별도 검증이며 로컬 집계 JSON이 필요하다.
