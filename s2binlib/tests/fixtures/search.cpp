// Source of search.dll and search.so, small stand-ins for a game module. Like in the game, functions are
// padded with int3, which the linker does between sections:
//   clang++ --target=x86_64-pc-windows-msvc -O2 -ffunction-sections -ffreestanding -nostdlib -fuse-ld=lld -shared -Wl,-noentry -Wl,-nodefaultlib search.cpp -o search.dll
//   clang++ --target=x86_64-linux-gnu -O2 -ffunction-sections -ffreestanding -fPIC -fno-asynchronous-unwind-tables -fno-exceptions -nostdlib -fuse-ld=lld -shared -Wl,-O2 -Wl,-Bsymbolic -s search.cpp -o search.so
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
