// Patterns common in older game engine code (MFC-like containers, deep
// inheritance chains, mixed bit-fields, packed file headers).
#include <stdint.h>
typedef unsigned char BYTE; typedef unsigned short WORD; typedef uint32_t DWORD; typedef int32_t LONG;

class CString { public: CString(); ~CString(); char *m_pchData; };
class CObject { public: virtual ~CObject(); };
class CPtrList : public CObject { public: CPtrList(); struct CNode { CNode *pNext, *pPrev; void *data; };
  CNode *m_pNodeHead, *m_pNodeTail; int m_nCount; CNode *m_pNodeFree; void *m_pBlocks; int m_nBlockSize; };
template <class B, class T> class CTypedPtrList : public B { public: T GetHead(); };
struct CPoint { LONG x, y; };
struct CRect { LONG left, top, right, bottom; };
class CResRef { public: CResRef(); BYTE m_resRef[8]; };

class CGameObject { public: CGameObject(); virtual ~CGameObject(); BYTE m_objectType; CPoint m_pos; LONG m_posZ; short m_listType; BYTE m_flags; };
class CGameAIBase : public CGameObject { public: CGameAIBase(); BYTE m_bActive; short m_nTimer; CTypedPtrList<CPtrList, int*> m_queue; BYTE m_curAction; };
class CGameSprite : public CGameAIBase { public: CGameSprite(); BYTE m_animState; CString m_name; DWORD m_flags2 : 1; DWORD m_flags3 : 7; BYTE m_tail; };

struct CAIObjectType { BYTE EnemyAlly, General, Race, Class; LONG Instance; BYTE SpecialCase[5]; BYTE Gender; BYTE Alignment; };
class CDerivedStatsTemplate { public: short m_nArmorClass; short m_nTHAC0; BYTE m_nLevel1; BYTE pad; long m_genFlags; DWORD m_classMask; short m_nSaves[5]; };
class CDerivedStats : public CDerivedStatsTemplate { public: CDerivedStats(); ~CDerivedStats(); CTypedPtrList<CPtrList, long*> m_cImmunities; BYTE m_tail; short m_after; };

#pragma pack(push, 1)
struct CItemHeader { char sig[4]; char ver[4]; DWORD nameRef; WORD flags; BYTE type; CResRef icon; DWORD price; };
struct Bitty { BYTE a : 3; WORD b : 9; DWORD c : 20; };
#pragma pack(pop)

struct alignas(16) Vec4 { float v[4]; };
struct HasVec { char c; Vec4 v; char d; };
struct HasArrOfTail { CGameObject objs[2]; BYTE b; };
struct StatBlock { short s[3]; CString str; BYTE b[3]; };
class Last : public StatBlock { public: BYTE z; };
union Variant { DWORD dw; float f; CPoint pt; };
struct VariantHolder { BYTE kind; Variant v; BYTE after; };
enum class E16 : short { a, b };
struct WithE { E16 e; BYTE b; E16 f; long long ll; wchar_t w; };

CGameObject::CGameObject() {} CGameObject::~CGameObject() {} CGameAIBase::CGameAIBase() {} CGameSprite::CGameSprite() {}
CString::CString() {} CString::~CString() {} CObject::~CObject() {} CPtrList::CPtrList() {} CResRef::CResRef() {}
CDerivedStats::CDerivedStats() {} CDerivedStats::~CDerivedStats() {}

#define USE(T) T use_##T;
USE(CGameSprite) USE(CAIObjectType) USE(CDerivedStats) USE(CItemHeader) USE(Bitty) USE(HasVec)
USE(HasArrOfTail) USE(Last) USE(VariantHolder) USE(WithE) USE(CRect)
int main() { return 0; }
