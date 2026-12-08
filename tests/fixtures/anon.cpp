// Anonymous unions and structs, whose members the PDB flattens into the
// enclosing field list.
#include <stdint.h>
union LargeInt { struct { uint32_t LowPart; long HighPart; }; struct { uint32_t LowPart; long HighPart; } u; long long QuadPart; };
struct Variant { short vt; union { long l; double d; struct { void *p; wchar_t w; } rec; struct { char c; short s; int i; }; }; char tail; };
struct Effect { int type; union { struct { short a, b; } pair; long l2; }; wchar_t name[3]; union { char x; double y; }; int last; };
union Mixed { struct { char a; long b; char c; }; wchar_t w[5]; };
struct Deep { char c; union { struct { char d; union { int e; long f; }; char g; }; double h; }; char z; };
#define USE(T) T use_##T;
USE(LargeInt) USE(Variant) USE(Effect) USE(Mixed) USE(Deep)
int main() { return 0; }
