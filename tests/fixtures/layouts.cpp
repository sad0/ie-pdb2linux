// Layout test cases: compiled for Windows (clang-cl, CodeView PDB) and for
// Linux (clang, DWARF). The DWARF layouts are the ground truth for the tool.
#include <stdint.h>
#include <stddef.h>

struct Pod { char c; int i; short s; };
struct WithLong { long a; unsigned long b; char c; };
struct WithWchar { wchar_t w[4]; char c; };

class Base { public: Base(); virtual ~Base(); int x; char tail; };
class Derived : public Base { public: Derived(); char d; short e; };
struct NonPodTail { NonPodTail(); int64_t big; char small; };
struct UsesTail : NonPodTail { char next; int after; };
struct PodTail { int64_t big; char small; };
struct UsesPodTail : PodTail { char next; };

struct Bits { unsigned a : 3; unsigned b : 5; unsigned char c : 2; unsigned d : 20; short e : 4; };
struct Bits2 { char a; int b : 4; char c : 3; long long d : 33; };

#pragma pack(push, 1)
struct Packed1 { char c; int i; double d; };
#pragma pack(pop)
#pragma pack(push, 4)
struct Packed4 { char c; double d; int64_t q; };
#pragma pack(pop)

enum Color { Red, Green, Blue };
enum class Small : uint8_t { A, B };
struct Enums { Color c; Small s; Color c2; };

class IFoo { public: virtual void foo() = 0; };
class IBar { public: virtual void bar() = 0; };
class Multi : public IFoo, public IBar { public: Multi(); void foo() override; void bar() override; int m; };

struct Inner { int a; char b; };
struct Outer { Inner in[3]; Inner *p; Pod pods[2][2]; void (*fn)(int); };
union U { int i; double d; char c[13]; };
struct WithUnion { char tag; U u; };

struct Empty {};
struct EmptyBase : Empty { int v; };
class Plain { public: Plain(); int a; private: int b; };
struct Holder { Plain p; char c; };
struct Nested { struct Sub { short s; } sub; char c; };
struct WithLD { char c; long double ld; };
class TailDer : public Base { public: TailDer(); int y; };

typedef int (Base::*PMF)(int);
struct WithPMF { char c; PMF pmf; };

struct Fwd;
struct UsesFwd { Fwd *f; int n; };
struct Fwd { double d; };

template <class T> struct Tpl { T val; char tag; };
struct UsesTpl { Tpl<int> a; Tpl<long> b; Tpl<char*> c; };

class VDer : public virtual Base { public: VDer(); int vd; };

Base::Base() {} Base::~Base() {} Derived::Derived() {} NonPodTail::NonPodTail() {}
Multi::Multi() {} void Multi::foo() {} void Multi::bar() {} Plain::Plain() {} TailDer::TailDer() {} VDer::VDer() {}

#define USE(T) T use_##T;
USE(Pod) USE(WithLong) USE(WithWchar) USE(Derived) USE(UsesTail) USE(UsesPodTail) USE(Bits) USE(Bits2)
USE(Packed1) USE(Packed4) USE(Enums) USE(Multi) USE(Outer) USE(WithUnion) USE(EmptyBase) USE(Holder)
USE(Nested) USE(WithLD) USE(TailDer) USE(WithPMF) USE(UsesFwd) USE(Fwd) USE(UsesTpl) USE(VDer)
int main() { return 0; }
