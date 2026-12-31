// TEST ONLY. KYBER_UNLOAD_TEST: 0 = game as it is, 1 = only look for leftover links, 2 = also remove them.
#include <Base/Log.h>
#include <Hook/HookManager.h>
#include <Windows.h>
#include <atomic>
#include <cstdlib>
#include <vector>

namespace Kyber
{
namespace
{
using u64 = unsigned long long;
constexpr u64 kResourceVtable = 0x142F02308; // the resource type seen in the crashes
constexpr u64 kLinkLists[] = { 0x10, 0x30, 0x50 };
constexpr u64 kWeakLinks = 0x50;

struct Link
{
    u64 resource;
    u64 data;
};

int Mode()
{
    static const int mode = [] {
        const char* value = std::getenv("KYBER_UNLOAD_TEST");
        const int m = value ? std::atoi(value) : 1;
        KYBER_LOG(Info, "[Unload] mode " << m);
        return m;
    }();
    return mode;
}

u64 At(u64 address)
{
    return *reinterpret_cast<u64*>(address);
}

// The registry's own lock (a normal critical section at +0x20). Safe to enter again on the same thread.
struct RegistryLock
{
    explicit RegistryLock(u64 registry)
        : section(reinterpret_cast<CRITICAL_SECTION*>(registry + 0x20))
    {
        EnterCriticalSection(section);
    }
    ~RegistryLock()
    {
        LeaveCriticalSection(section);
    }
    CRITICAL_SECTION* section;
};

int CountLinks(u64 peer, u64 list, u64 resource)
{
    const u64 begin = At(peer + list), end = At(peer + list + 8), capacity = At(peer + list + 16);
    if (!begin || end <= begin || capacity < end || (end - begin) % sizeof(Link) != 0 || end - begin > 0x100000)
        return 0;
    int found = 0;
    for (u64 at = begin; at < end; at += sizeof(Link))
        found += At(at) == resource;
    return found;
}

std::atomic<u64> s_calls{ 0 }, s_left[3]{}, s_removed{ 0 }, s_stuck{ 0 }, s_otherType{ 0 };
} // namespace

unsigned long long ResourceUnregisterTestHk(
    unsigned long long registry, unsigned long long resource, unsigned long long a3, unsigned long long a4)
{
    static auto trampoline = HookManager::Call(ResourceUnregisterTestHk);
    const u64 type = registry && resource ? At(resource) : 0;
    const u64 result = trampoline(registry, resource, a3, a4);
    if (!type || Mode() == 0)
        return result;

    const u64 call = ++s_calls;
    if (type != kResourceVtable && ++s_otherType <= 10)
        KYBER_LOG(Info, "[Unload] other type 0x" << std::hex << type << " resource 0x" << resource);

    RegistryLock lock(registry);
    const std::vector<u64> peers(reinterpret_cast<u64*>(At(registry)), reinterpret_cast<u64*>(At(registry + 8)));
    for (const u64 peer : peers)
    {
        if (!peer || peer == resource || At(peer) != kResourceVtable)
            continue;
        for (int i = 0; i < 3; ++i)
        {
            const int left = CountLinks(peer, kLinkLists[i], resource);
            if (!left)
                continue;
            const u64 total = s_left[i] += left;
            if (total <= 40 || total % 500 == 0)
            {
                KYBER_LOG(Info, "[Unload] leftover in +0x" << std::hex << kLinkLists[i] << ": peer 0x" << peer << " -> removed 0x" << resource
                                                          << std::dec << " (" << left << "), call " << call);
            }
            if (Mode() != 2 || kLinkLists[i] != kWeakLinks)
                continue;
            for (int before = left; before > 0;)
            {
                reinterpret_cast<u64 (*)(u64, u64)>(0x14083F6B0)(peer, resource);
                const int now = CountLinks(peer, kWeakLinks, resource);
                if (now >= before)
                {
                    if (++s_stuck <= 10)
                        KYBER_LOG(Warning, "[Unload] link was not removed, peer 0x" << std::hex << peer);
                    break;
                }
                s_removed += before - now;
                before = now;
            }
        }
    }
    if (call % 2000 == 0)
    {
        KYBER_LOG(Info, "[Unload] calls " << call << ", registered " << peers.size() << ", leftovers " << s_left[0].load() << "/" << s_left[1].load()
                                          << "/" << s_left[2].load() << ", removed " << s_removed.load() << ", stuck " << s_stuck.load()
                                          << ", other type " << s_otherType.load());
    }
    return result;
}
} // namespace Kyber
