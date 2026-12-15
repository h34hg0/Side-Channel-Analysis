# ML-KEM-768 부채널 분석 — A와 B

ChipWhisperer Husky·CW308-STM32F415에서 PQClean **ML-KEM-768 clean (`-O3`)** 디캡슐화의 두 누출점을 분석하는 논문 실험 저장소다. **A**는 비밀키 `polyvec_basemul_acc_montgomery`(NTT 도메인), **B**는 FO 재암호화의 `poly_frommsg`(원 도메인)다. `poly_tomsg` 트리거만 제거했고 암호 연산 자체는 유지했다.

## 결과와 해석 범위

- 저장된 A/B 단독 실험은 PKE 비밀 다항식 계수의 복구를 다룬다. 거부 시드 `z`를 포함한 디캡슐화 키 전체의 복구와는 다르다.
- 원고의 융합 비교는 **A에 N파형 + B에 N파형(총 2N)**과 **B 단독 N파형**을 비교한다. 여섯 설정 중 참값 기준 최선의 복구 수를 택한 *oracle-assisted* 결과이므로, 동일 총 파형 예산의 blind 결합 이득/무이득으로 해석하면 안 된다.
- `jupyter/template/course/06`의 동일 총예산 재분석은 원고와 별개다. 해당 노트북은 Git에서 제외한 `traces/equal-total-reanalysis/aggregate_results.json`을 선택적으로 읽는다. 이 저장소만으로 그 결과를 재생성할 수 없다. 자세한 지표·제약은 `jupyter/template/analysis/03-multikey-fusion-analysis.ipynb`와 `jupyter/template/scripts/analyze_final.py`를 참고한다.
- 기존 NPZ의 옛 `trigger_bits=4`는 당시 C(`poly_frommsg`), 현 펌웨어의 `trigger_bits=2`는 B(`poly_frommsg`)다. 이전 비트를 소급 변경하지 말고, 새 빌드에서 프로파일과 공격 파형을 함께 다시 수집해야 한다.

## 저장소 구성

| 경로 | 역할 |
|---|---|
| `firmware/mcu/simpleserial-mlkem/` | SimpleSerial 2.1(230400 baud) 펌웨어·빌드 옵션 |
| `firmware/mcu/pqm4/mupq/pqclean/crypto_kem/ml-kem-768/clean/` | ML-KEM-768 clean; `indcpa.c`의 A/B 트리거만 계측용 수정 |
| `firmware/mcu/{Makefile.inc,crypto/,hal/,simpleserial/}` | 빌드·UART·STM32F4 HAL 의존성 (HAL 추가 파일은 서브모듈) |
| `jupyter/Setup_Scripts/` | 보드 연결 스크립트 |
| `jupyter/template/` | A(basemul)·B(poly_frommsg) 캡처·프로파일·공격·융합 분석 |
| `jupyter/template/capture/` | A/B 프로파일·공격 파형 수집 (01~06) |
| `jupyter/template/course/` | A/B 누출·템플릿 공격·결합 학습 (00~06) |
| `jupyter/template/analysis/`, `figures/`, `scripts/` | 결과 분석, 그림, 산술·공격 코드 |
| `tools/verify_emu.py` | 보드 없이 ELF 복호화·트리거 검증 |

`traces/*.npz`와 집계 JSON은 Git에 포함하지 않는다. 데이터 없이는 분석 노트북을 처음부터 실행할 수 없다. 원고 초안과 개인 계획 파일도 공개 저장소에 올리지 않는다.

## 빌드·검증

```bash
git clone --recursive https://github.com/h34hg0/Side-Channel-Analysis.git
cd Side-Channel-Analysis
# Ubuntu/WSL: sudo apt install gcc-arm-none-eabi libnewlib-arm-none-eabi make
pip install -r requirements.txt
cd firmware/mcu/simpleserial-mlkem
make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=1 TRIGGER_B=0 clean
make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=1 TRIGGER_B=0 -j4 # A 전용
# B 전용으로 전환할 때도 clean 후 재빌드
make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=0 TRIGGER_B=1 clean
make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=0 TRIGGER_B=1 -j4
cd ../../..
python tools/verify_emu.py firmware/mcu/simpleserial-mlkem/simpleserial-mlkem768-clean-CW308_STM32F4.elf -n 3
```

펌웨어는 **768 clean만** 빌드한다. `TRIGGER_A=1`은 `indcpa_dec`의 basemul, `TRIGGER_B=1`은 `indcpa_enc`의 `poly_frommsg`에만 펄스를 건다. B는 `crypto_kem_dec`의 FO 재암호화 때 발생한다. `TRIGGER_C`는 지원하지 않는다. `i` 응답의 트리거 비트는 **A=1, B=2**(둘 다 켜면 3)다. 파일명에는 트리거 옵션이 없어 마지막 빌드로 덮어쓰므로 플래시 전 `i` 응답을 확인한다. 실제 보드 캡처는 에뮬레이터 검증과 별개다.

캡처 노트북은 해당 디렉터리에서 실행한다. A/B 단독 빌드는 각각 `EXPECTED_FW=[3,3,1,240]` / `[3,3,2,240]`을 요구한다. 클럭·게인·최적화 수준·바이너리가 달라지면 기존 POI와 파형을 그대로 비교하지 않는다.

## 출처와 라이선스

[pqm4](https://github.com/mupq/pqm4)·[PQClean](https://github.com/PQClean/PQClean)의 ML-KEM clean 소스(`clean/LICENSE` 유지)와 [ChipWhisperer](https://github.com/newaetech/chipwhisperer)의 빌드·통신·HAL 파일(`firmware/mcu/LICENSE-chipwhisperer.txt`)을 포함한다. STM32F4 HAL은 `chipwhisperer-fw-extra` 서브모듈이다. 출처 버전은 `firmware/mcu/{pqm4/VERSION,CHIPWHISPERER_VERSION}`에 있다.

`tools/import_pqm4.sh`와 `tools/import_chipwhisperer.sh`는 개발용 재반입 스크립트다. pqm4 재반입은 계측한 `indcpa.c`를 덮어쓰므로 A/B 트리거를 복원하고 다시 검증해야 한다.
