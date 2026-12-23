//go:build gc && !purego

#include "textflag.h"

// Byte shuffles that turn each word right by 24 bits and by 16
DATA ror24<>+0(SB)/8, $0x0201000706050403
DATA ror24<>+8(SB)/8, $0x0a09080f0e0d0c0b
GLOBL ror24<>(SB), RODATA|NOPTR, $16
DATA ror16<>+0(SB)/8, $0x0100070605040302
DATA ror16<>+8(SB)/8, $0x09080f0e0d0c0b0a
GLOBL ror16<>(SB), RODATA|NOPTR, $16

// 128 bits hold two words of a round's v0 to v15: register 0 has v0 v1, 1 has
// v2 v3, and so on to 7. Its rows are then 0 1, 2 3, 4 5 and 6 7; 8 to 13 are
// free. A Y register holds the same of a second round in its upper half.

// SUM is x += y + 2*lo(x)*lo(y), over a row
#define SUM(x0, x1, y0, y1) \
	VPMULUDQ x0, y0, Y8; \
	VPMULUDQ x1, y1, Y9; \
	VPADDQ   y0, x0, x0; \
	VPADDQ   y1, x1, x1; \
	VPADDQ   Y8, Y8, Y8; \
	VPADDQ   Y9, Y9, Y9; \
	VPADDQ   Y8, x0, x0; \
	VPADDQ   Y9, x1, x1

// MIX is both halves of G over the four columns that rows a, b, c and d make
#define MIX(a0, a1, b0, b1, c0, c1, d0, d1) \
	SUM(a0, a1, b0, b1); \
	VPXOR   a0, d0, d0; \
	VPXOR   a1, d1, d1; \
	VPSHUFD $0xB1, d0, d0; \
	VPSHUFD $0xB1, d1, d1; \
	SUM(c0, c1, d0, d1); \
	VPXOR   c0, b0, b0; \
	VPXOR   c1, b1, b1; \
	VPSHUFB Y14, b0, b0; \
	VPSHUFB Y14, b1, b1; \
	SUM(a0, a1, b0, b1); \
	VPXOR   a0, d0, d0; \
	VPXOR   a1, d1, d1; \
	VPSHUFB Y15, d0, d0; \
	VPSHUFB Y15, d1, d1; \
	SUM(c0, c1, d0, d1); \
	VPXOR   c0, b0, b0; \
	VPXOR   c1, b1, b1; \
	VPADDQ  b0, b0, Y8; \
	VPADDQ  b1, b1, Y9; \
	VPSRLQ  $63, b0, b0; \
	VPSRLQ  $63, b1, b1; \
	VPXOR   Y8, b0, b0; \
	VPXOR   Y9, b1, b1

// ROUND mixes the columns, then the diagonals as columns: row b turned by one
// word, c by two, which swaps its registers, and d by three; then b and d back
#define ROUND \
	MIX(Y0, Y1, Y2, Y3, Y4, Y5, Y6, Y7); \
	VPALIGNR $8, Y2, Y3, Y10; \
	VPALIGNR $8, Y3, Y2, Y11; \
	VPALIGNR $8, Y7, Y6, Y12; \
	VPALIGNR $8, Y6, Y7, Y13; \
	MIX(Y0, Y1, Y10, Y11, Y5, Y4, Y12, Y13); \
	VPALIGNR $8, Y11, Y10, Y2; \
	VPALIGNR $8, Y10, Y11, Y3; \
	VPALIGNR $8, Y12, Y13, Y6; \
	VPALIGNR $8, Y13, Y12, Y7

// ROWS is row over two lines of t
#define ROWS(at) \
	VMOVDQU      (at+0)(CX), X0; \
	VMOVDQU      (at+16)(CX), X1; \
	VMOVDQU      (at+32)(CX), X2; \
	VMOVDQU      (at+48)(CX), X3; \
	VMOVDQU      (at+64)(CX), X4; \
	VMOVDQU      (at+80)(CX), X5; \
	VMOVDQU      (at+96)(CX), X6; \
	VMOVDQU      (at+112)(CX), X7; \
	VINSERTI128  $1, (at+128)(CX), Y0, Y0; \
	VINSERTI128  $1, (at+144)(CX), Y1, Y1; \
	VINSERTI128  $1, (at+160)(CX), Y2, Y2; \
	VINSERTI128  $1, (at+176)(CX), Y3, Y3; \
	VINSERTI128  $1, (at+192)(CX), Y4, Y4; \
	VINSERTI128  $1, (at+208)(CX), Y5, Y5; \
	VINSERTI128  $1, (at+224)(CX), Y6, Y6; \
	VINSERTI128  $1, (at+240)(CX), Y7, Y7; \
	ROUND; \
	VMOVDQU      X0, (at+0)(CX); \
	VMOVDQU      X1, (at+16)(CX); \
	VMOVDQU      X2, (at+32)(CX); \
	VMOVDQU      X3, (at+48)(CX); \
	VMOVDQU      X4, (at+64)(CX); \
	VMOVDQU      X5, (at+80)(CX); \
	VMOVDQU      X6, (at+96)(CX); \
	VMOVDQU      X7, (at+112)(CX); \
	VEXTRACTI128 $1, Y0, (at+128)(CX); \
	VEXTRACTI128 $1, Y1, (at+144)(CX); \
	VEXTRACTI128 $1, Y2, (at+160)(CX); \
	VEXTRACTI128 $1, Y3, (at+176)(CX); \
	VEXTRACTI128 $1, Y4, (at+192)(CX); \
	VEXTRACTI128 $1, Y5, (at+208)(CX); \
	VEXTRACTI128 $1, Y6, (at+224)(CX); \
	VEXTRACTI128 $1, Y7, (at+240)(CX)

// COLUMNS is column at two places of t side by side
#define COLUMNS(at) \
	VMOVDQU (at+0)(CX), Y0; \
	VMOVDQU (at+128)(CX), Y1; \
	VMOVDQU (at+256)(CX), Y2; \
	VMOVDQU (at+384)(CX), Y3; \
	VMOVDQU (at+512)(CX), Y4; \
	VMOVDQU (at+640)(CX), Y5; \
	VMOVDQU (at+768)(CX), Y6; \
	VMOVDQU (at+896)(CX), Y7; \
	ROUND; \
	VMOVDQU Y0, (at+0)(CX); \
	VMOVDQU Y1, (at+128)(CX); \
	VMOVDQU Y2, (at+256)(CX); \
	VMOVDQU Y3, (at+384)(CX); \
	VMOVDQU Y4, (at+512)(CX); \
	VMOVDQU Y5, (at+640)(CX); \
	VMOVDQU Y6, (at+768)(CX); \
	VMOVDQU Y7, (at+896)(CX)

// func fillAVX2(out, prev, ref, t *Block)
TEXT ·fillAVX2(SB), NOSPLIT, $0-32
	MOVQ out+0(FP), DI
	MOVQ prev+8(FP), SI
	MOVQ ref+16(FP), DX
	MOVQ t+24(FP), CX
	VBROADCASTI128 ror24<>(SB), Y14
	VBROADCASTI128 ror16<>(SB), Y15

	MOVQ $1024, AX

before: // t = prev ^ ref, out ^= t
	SUBQ    $64, AX
	VMOVDQU (SI)(AX*1), Y0
	VMOVDQU 32(SI)(AX*1), Y1
	VPXOR   (DX)(AX*1), Y0, Y0
	VPXOR   32(DX)(AX*1), Y1, Y1
	VMOVDQU Y0, (CX)(AX*1)
	VMOVDQU Y1, 32(CX)(AX*1)
	VPXOR   (DI)(AX*1), Y0, Y0
	VPXOR   32(DI)(AX*1), Y1, Y1
	VMOVDQU Y0, (DI)(AX*1)
	VMOVDQU Y1, 32(DI)(AX*1)
	JNZ     before

	ROWS(0)
	ROWS(256)
	ROWS(512)
	ROWS(768)
	COLUMNS(0)
	COLUMNS(32)
	COLUMNS(64)
	COLUMNS(96)

	MOVQ $1024, AX

after: // out ^= t
	SUBQ    $64, AX
	VMOVDQU (DI)(AX*1), Y0
	VMOVDQU 32(DI)(AX*1), Y1
	VPXOR   (CX)(AX*1), Y0, Y0
	VPXOR   32(CX)(AX*1), Y1, Y1
	VMOVDQU Y0, (DI)(AX*1)
	VMOVDQU Y1, 32(DI)(AX*1)
	JNZ     after

	VZEROUPPER
	RET

// SUMX, MIXX and ROUNDX are the same in SSSE3, where the last operand is an input
#define SUMX(x0, x1, y0, y1) \
	MOVO    x0, X8; \
	MOVO    x1, X9; \
	PMULULQ y0, X8; \
	PMULULQ y1, X9; \
	PADDQ   y0, x0; \
	PADDQ   y1, x1; \
	PADDQ   X8, X8; \
	PADDQ   X9, X9; \
	PADDQ   X8, x0; \
	PADDQ   X9, x1

#define MIXX(a0, a1, b0, b1, c0, c1, d0, d1) \
	SUMX(a0, a1, b0, b1); \
	PXOR   a0, d0; \
	PXOR   a1, d1; \
	PSHUFD $0xB1, d0, d0; \
	PSHUFD $0xB1, d1, d1; \
	SUMX(c0, c1, d0, d1); \
	PXOR   c0, b0; \
	PXOR   c1, b1; \
	PSHUFB X14, b0; \
	PSHUFB X14, b1; \
	SUMX(a0, a1, b0, b1); \
	PXOR   a0, d0; \
	PXOR   a1, d1; \
	PSHUFB X15, d0; \
	PSHUFB X15, d1; \
	SUMX(c0, c1, d0, d1); \
	PXOR   c0, b0; \
	PXOR   c1, b1; \
	MOVO   b0, X8; \
	MOVO   b1, X9; \
	PADDQ  X8, X8; \
	PADDQ  X9, X9; \
	PSRLQ  $63, b0; \
	PSRLQ  $63, b1; \
	PXOR   X8, b0; \
	PXOR   X9, b1

#define ROUNDX \
	MIXX(X0, X1, X2, X3, X4, X5, X6, X7); \
	MOVO    X3, X10; \
	PALIGNR $8, X2, X10; \
	MOVO    X2, X11; \
	PALIGNR $8, X3, X11; \
	MOVO    X6, X12; \
	PALIGNR $8, X7, X12; \
	MOVO    X7, X13; \
	PALIGNR $8, X6, X13; \
	MIXX(X0, X1, X10, X11, X5, X4, X12, X13); \
	MOVO    X10, X2; \
	PALIGNR $8, X11, X2; \
	MOVO    X11, X3; \
	PALIGNR $8, X10, X3; \
	MOVO    X13, X6; \
	PALIGNR $8, X12, X6; \
	MOVO    X12, X7; \
	PALIGNR $8, X13, X7

// LINE is row, or column, over 8 pairs of words step bytes apart
#define LINE(step) \
	MOVOU (0*step)(CX), X0; \
	MOVOU (1*step)(CX), X1; \
	MOVOU (2*step)(CX), X2; \
	MOVOU (3*step)(CX), X3; \
	MOVOU (4*step)(CX), X4; \
	MOVOU (5*step)(CX), X5; \
	MOVOU (6*step)(CX), X6; \
	MOVOU (7*step)(CX), X7; \
	ROUNDX; \
	MOVOU X0, (0*step)(CX); \
	MOVOU X1, (1*step)(CX); \
	MOVOU X2, (2*step)(CX); \
	MOVOU X3, (3*step)(CX); \
	MOVOU X4, (4*step)(CX); \
	MOVOU X5, (5*step)(CX); \
	MOVOU X6, (6*step)(CX); \
	MOVOU X7, (7*step)(CX)

// func fillSSSE3(out, prev, ref, t *Block)
TEXT ·fillSSSE3(SB), NOSPLIT, $0-32
	MOVQ  out+0(FP), DI
	MOVQ  prev+8(FP), SI
	MOVQ  ref+16(FP), DX
	MOVQ  t+24(FP), CX
	MOVOU ror24<>(SB), X14
	MOVOU ror16<>(SB), X15

	MOVQ $1024, AX

before: // t = prev ^ ref, out ^= t
	SUBQ  $32, AX
	MOVOU (SI)(AX*1), X0
	MOVOU 16(SI)(AX*1), X1
	MOVOU (DX)(AX*1), X2
	MOVOU 16(DX)(AX*1), X3
	MOVOU (DI)(AX*1), X4
	MOVOU 16(DI)(AX*1), X5
	PXOR  X2, X0
	PXOR  X3, X1
	PXOR  X0, X4
	PXOR  X1, X5
	MOVOU X0, (CX)(AX*1)
	MOVOU X1, 16(CX)(AX*1)
	MOVOU X4, (DI)(AX*1)
	MOVOU X5, 16(DI)(AX*1)
	JNZ   before

	MOVQ $8, AX

rows:
	LINE(16)
	ADDQ $128, CX
	DECQ AX
	JNZ  rows

	SUBQ $1024, CX
	MOVQ $8, AX

columns:
	LINE(128)
	ADDQ $16, CX
	DECQ AX
	JNZ  columns

	SUBQ $128, CX
	MOVQ $1024, AX

after: // out ^= t
	SUBQ  $32, AX
	MOVOU (DI)(AX*1), X0
	MOVOU 16(DI)(AX*1), X1
	MOVOU (CX)(AX*1), X2
	MOVOU 16(CX)(AX*1), X3
	PXOR  X2, X0
	PXOR  X3, X1
	MOVOU X0, (DI)(AX*1)
	MOVOU X1, 16(DI)(AX*1)
	JNZ   after
	RET

// func features() (ssse3, avx2 bool)
TEXT ·features(SB), NOSPLIT, $0-2
	MOVB $0, ssse3+0(FP)
	MOVB $0, avx2+1(FP)
	XORL AX, AX
	CPUID
	MOVL AX, DI          // the highest leaf there is
	MOVL $1, AX
	XORL CX, CX
	CPUID
	BTL  $9, CX
	SETCS ssse3+0(FP)
	CMPL DI, $7
	JLT  done
	ANDL $0x18000000, CX // OSXSAVE, without which there is no XGETBV, and AVX
	CMPL CX, $0x18000000
	JNE  done
	XORL CX, CX
	XGETBV
	ANDL $6, AX          // the OS keeps both halves of a Y register
	CMPL AX, $6
	JNE  done
	MOVL $7, AX
	XORL CX, CX
	CPUID
	BTL  $5, BX
	SETCS avx2+1(FP)

done:
	RET
