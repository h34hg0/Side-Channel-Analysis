# ML-KEM-768 clean firmware for the A (basemul) / B (poly_frommsg) paper.
#
#   make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=1 TRIGGER_B=0
#   make PLATFORM=CW308_STM32F4 OPT=3 TRIGGER_A=0 TRIGGER_B=1
#
#   Only ML-KEM-768 PQClean clean is included. Trigger macros are instrumented
#   in indcpa.c; all other crypto sources retain their upstream implementation.
#   TRIGGER_A: secret-key basemul in indcpa_dec (default on)
#   TRIGGER_B: poly_frommsg in FO re-encryption indcpa_enc (default off)
#   Host protocol: SimpleSerial 2.1 at 230400 baud, 240-byte chunks.
#   Output: simpleserial-mlkem768-clean-<PLATFORM>.hex

PARAMS    := 768
IMPL      := clean
TRIGGER_A ?= 1
TRIGGER_B ?= 0
ifneq ($(origin TRIGGER_C),undefined)
  $(error TRIGGER_C was removed; use TRIGGER_B=1 for poly_frommsg)
endif
ifdef TRIGGER
  TRIGGER_A := $(TRIGGER)
  TRIGGER_B := $(TRIGGER)
endif

ifneq ($(PARAMS),768)
  $(error Only ML-KEM-768 is included (got PARAMS=$(PARAMS)))
endif
ifneq ($(IMPL),clean)
  $(error Only PQClean clean is included (got IMPL=$(IMPL)))
endif
ifeq ($(filter $(TRIGGER_A),0 1),)
  $(error TRIGGER_A must be 0 or 1 (got '$(TRIGGER_A)'))
endif
ifeq ($(filter $(TRIGGER_B),0 1),)
  $(error TRIGGER_B must be 0 or 1 (got '$(TRIGGER_B)'))
endif

# ---------------------------------------------------------------------------
# ChipWhisperer build system: firmware/mcu of this repository (same layout as
# chipwhisperer/firmware/mcu). The STM32F4 HAL is the hal/chipwhisperer-fw-extra submodule.
FIRMWAREPATH = ../.
ifeq ($(PLATFORM),CW308_STM32F4)
  ifeq ($(wildcard $(FIRMWAREPATH)/hal/chipwhisperer-fw-extra/stm32f4/Makefile.stm32f4),)
    $(error STM32F4 HAL missing: run 'git submodule update --init --depth 1' in the repository root)
  endif
endif

# ---------------------------------------------------------------------------
# PQClean ML-KEM-768 clean sources (the only implementation used by this paper).
PQM4 = $(FIRMWAREPATH)/pqm4
IMPL_DIR = $(PQM4)/mupq/pqclean/crypto_kem/ml-kem-768/clean

TARGET = simpleserial-mlkem$(PARAMS)-$(IMPL)

SRC  += simpleserial-mlkem.c
SRC  += $(notdir $(wildcard $(IMPL_DIR)/*.c)) fips202.c
ASRC += $(notdir $(wildcard $(IMPL_DIR)/*.S)) keccakf1600.S
# Bare file names + VPATH: CW's 'make clean' removes $(SRC:.c=.i), which must not
# reach pqm4's matacc.i.
VPATH        += :$(IMPL_DIR):$(PQM4)/common:$(PQM4)/mupq/common
EXTRAINCDIRS += $(IMPL_DIR) $(PQM4)/mupq/common

CDEFS += -DMLKEM_IMPL_CLEAN -DMLKEM_NAMESPACE=PQCLEAN_MLKEM768_CLEAN_
CDEFS += -DMLKEM_PARAMS=$(PARAMS)
ifeq ($(TRIGGER_A),1)
  CDEFS += -DMLKEM_TRIGGER_A
  ifeq ($(shell grep -l MLKEM_TRIGGER_A $(IMPL_DIR)/*.c),)
    $(warning TRIGGER_A=1 but no '#ifdef MLKEM_TRIGGER_A' in $(IMPL_DIR): firmware has no A trigger)
  endif
endif
ifeq ($(TRIGGER_B),1)
  CDEFS += -DMLKEM_TRIGGER_B
  ifeq ($(shell grep -l MLKEM_TRIGGER_B $(IMPL_DIR)/*.c),)
    $(warning TRIGGER_B=1 but no '#ifdef MLKEM_TRIGGER_B' in $(IMPL_DIR): firmware has no B trigger)
  endif
endif

# pqm4 asm keeps values in FPU registers (vmov); CW builds STM32F4 soft-float,
# so only the assembler needs the FPU. CP10/CP11 are enabled in main().
ASFLAGS += -mfpu=fpv4-sp-d16

SS_VER ?= SS_VER_2_1
ifneq ($(SS_VER),SS_VER_2_1)
  $(error simpleserial-mlkem uses SimpleSerial 2.1 (scmd = chunk index); got SS_VER=$(SS_VER))
endif
# ML-KEM brings its own code: no CW crypto library
CRYPTO_TARGET = NONE
EXTRA_OPTS = NO_EXTRA_OPTS
CFLAGS += -D$(EXTRA_OPTS)

include $(FIRMWAREPATH)/Makefile.inc

# ---------------------------------------------------------------------------
# OPT only applies to the ML-KEM code (pqm4/PQClean + fips202). The UART/HAL,
# SimpleSerial and command-handler objects are always built with -O$(COMM_OPT):
# at -O0 they are too slow to poll USART1 at 230400 baud and drop bytes
# (overrun) between the frame header and the CRC.
COMM_OPT ?= s
COMM_OBJS = simpleserial-mlkem.o simpleserial.o hal.o \
            stm32f4_hal.o stm32f4_hal_lowlevel.o stm32f4_sysmem.o stm32f4xx_hal_rng.o
$(addprefix $(OBJDIR)/,$(COMM_OBJS)): CFLAGS += -O$(COMM_OPT)
