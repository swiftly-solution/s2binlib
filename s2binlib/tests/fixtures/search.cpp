// Source of search.dll and search.so, small stand-ins for a game module. Like in the game, functions are
// padded with int3, which the linker does between sections:
//   clang++ --target=x86_64-pc-windows-msvc -O2 -ffunction-sections -ffreestanding -nostdlib -fuse-ld=lld -shared -Wl,-noentry -Wl,-nodefaultlib search.cpp -o search.dll
//   clang++ --target=x86_64-linux-gnu -O2 -ffunction-sections -ffreestanding -fPIC -fno-asynchronous-unwind-tables -fno-exceptions -nostdlib -fuse-ld=lld -shared -Wl,-O2 -Wl,-Bsymbolic -Wl,--apply-dynamic-relocs -s search.cpp -o search.so
#ifdef _WIN32
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C" __attribute__((visibility("default")))
#endif
#define NOINLINE __attribute__((noinline))

static volatile int sink;

struct ConVar { void* index; int* data; };
static ConVar sv_test, sv_other;
static ConVar cmd_test;

EXPORT NOINLINE void RegisterConVar(ConVar* self, const char* name, int flags) { self->index = (void*)name; sink = flags; }
EXPORT NOINLINE void RegisterConCommand(ConVar* self, const char* name, void (*callback)(), const char* help) { self->index = (void*)callback; sink = name[0] + help[0]; }

EXPORT NOINLINE void CommandHandler() { sink = 10; }
EXPORT NOINLINE void Log(const char* text);

// Both use the same string, only the vtable that holds them differs.
struct Named { virtual void Name(); };
struct Tag { virtual void Untag(); };
struct Filter { virtual void Accept(); };
struct Middle : Tag, Filter {};
struct Client : Named, Middle { void Name() override; };
void Named::Name() { sink = 1; }
void Tag::Untag() { sink = 2; }
void Filter::Accept() { Log("filtered"); }
void Client::Name() { Log("filtered"); sink = 3; }
#ifdef _WIN32
// No C++ runtime provides it here.
extern "C" const void* type_info_vtable[1] __asm__("??_7type_info@@6B@") = {};
#endif
static Client client;
// Makes the data section larger in memory than in the file.
static int initialized = 1;
static char zeroed[0x10000];
EXPORT int Touch(int i) { zeroed[i] = (char)++initialized; return zeroed[i / 2]; }
EXPORT Client* GetClient() { return &client; }

EXPORT NOINLINE void Initialize()
{
    RegisterConVar(&sv_test, "sv_test", 1);
    RegisterConVar(&sv_other, "sv_other", 2);
    RegisterConCommand(&cmd_test, "cmd_test", CommandHandler, "help");
}

EXPORT NOINLINE void Log(const char* text) { sink = text[0]; }
EXPORT NOINLINE void Fire(void* entity, const char* input, int value) { sink = input[0] + value; }
EXPORT NOINLINE void Spawn(int a, int b, int c, int d, const char* name) { sink = name[0] + a + b + c + d; }

// "Input" also ends another string, which linkers merge, and is contained in a third one.
EXPORT NOINLINE void UsesInput() { Log("Input"); }
EXPORT NOINLINE void UsesLongerStrings() { Log("AcceptInput"); Log("Input is longer"); }

EXPORT NOINLINE void UsesConVar() { sink = *sv_test.data; }
EXPORT NOINLINE void UsesBothConVars() { sink = *sv_test.data + *sv_other.data; }

EXPORT NOINLINE void Caller(void* entity) { Log("caller"); Fire(entity, "Explode", 3); Spawn(1, 2, 3, 4, "fifth argument"); }
EXPORT NOINLINE void OtherCaller() { Log("Explode"); }
EXPORT NOINLINE void TailCaller(void* entity) { Fire(entity, "Tail", 4); }

// Call chains. The thunk only jumps on, like the ones the game uses to adjust `this`.
EXPORT NOINLINE void Target(void* entity, const char* name) { sink = name[0] + *(int*)entity; }
EXPORT NOINLINE void Thunk(void* entity, const char* name) { Target((char*)entity + 8, name); }
#ifndef _WIN32
// An import, so that the call goes through the PLT.
extern "C" void ExternalLog(const char* text);
#endif
EXPORT NOINLINE void Chain(void* entity)
{
    UsesInput();
    Log("chain");
#ifndef _WIN32
    ExternalLog("chain");
#endif
    Thunk(entity, "thunk argument");
    UsesConVar();
}

#ifndef _WIN32
// Code that reaches its vtable through the start of it.
struct Thing { virtual void Run(); };
void Thing::Run() { sink = 30; }
EXPORT NOINLINE void* MakeThing(void** out)
{
    void* table;
    asm("lea _ZTV5Thing(%%rip), %0; add $16, %0" : "=r"(table));
    return *out = table;
}
#endif
