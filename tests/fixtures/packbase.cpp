// #pragma pack applied to classes with bases / vtables.
#include <stdint.h>
class CRes { public: CRes(); virtual ~CRes(); char resref[8]; int type; void *pData; uint32_t nSize; bool bLoaded; };
#pragma pack(push, 4)
class CResINI : public CRes { public: CResINI(); int bLoaded2; };
class Packed4V { public: Packed4V(); virtual ~Packed4V(); int a; };
struct P4 : CRes { char c; double d; };
#pragma pack(pop)
#pragma pack(push, 2)
struct P2 { char c; int64_t q; CRes r; char z; };
#pragma pack(pop)
CRes::CRes() {} CRes::~CRes() {} CResINI::CResINI() {} Packed4V::Packed4V() {} Packed4V::~Packed4V() {}
#define USE(T) T use_##T;
USE(CResINI) USE(Packed4V) USE(P4) USE(P2)
int main() { return 0; }
