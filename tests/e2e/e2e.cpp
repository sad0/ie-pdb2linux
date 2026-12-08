// End-to-end fixture: Linux executable with operator new + constructors.
#include <stdint.h>
typedef unsigned char BYTE; typedef uint32_t DWORD;
class CObject { public: CObject(); virtual ~CObject(); virtual void Serialize(); };
class CGameObject : public CObject { public: CGameObject(); ~CGameObject() override; virtual int GetType(); virtual void AIUpdate(); int64_t m_id; BYTE m_type; };
class CGameAIBase : public CGameObject { public: CGameAIBase(); int GetType() override; virtual void SetCurrAction(int); BYTE m_active; short m_timer; };
class CGameSprite : public CGameAIBase { public: CGameSprite(); void AIUpdate() override; BYTE m_anim; DWORD m_f1 : 3; DWORD m_f2 : 9; BYTE m_tail; };
namespace NS { struct Thing { Thing(); virtual ~Thing(); BYTE a; int64_t b; BYTE c; }; struct Thing2 : Thing { Thing2(); BYTE d; }; }
template <class T> class CList : public CObject { public: CList(); T *head; int count; };
CObject::CObject() {} CObject::~CObject() {} void CObject::Serialize() {}
CGameObject::CGameObject() : m_id(0), m_type(0) {} CGameObject::~CGameObject() {} int CGameObject::GetType() { return 1; } void CGameObject::AIUpdate() {}
CGameAIBase::CGameAIBase() : m_active(0), m_timer(0) {} int CGameAIBase::GetType() { return 2; } void CGameAIBase::SetCurrAction(int) {}
CGameSprite::CGameSprite() : m_anim(0), m_f1(0), m_f2(0), m_tail(0) {} void CGameSprite::AIUpdate() {}
NS::Thing::Thing() : a(0), b(0), c(0) {} NS::Thing::~Thing() {} NS::Thing2::Thing2() : d(0) {}
template <class T> CList<T>::CList() : head(0), count(0) {}
__attribute__((noinline)) CObject *make(int k) {
  switch (k) { case 0: return new CGameSprite; case 1: return new CGameAIBase; case 2: return new CGameObject;
  case 3: return (CObject*)new NS::Thing2; case 4: return (CObject*)new NS::Thing; default: return new CList<int>; } }
int main(int c, char **) { return make(c) != 0; }
