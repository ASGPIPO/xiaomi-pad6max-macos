#import <Cocoa/Cocoa.h>
#import <mach/mach.h>
#import <sys/sysctl.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <IOKit/IOKitLib.h>

@interface YudiStatsApp : NSObject <NSApplicationDelegate>
@property (strong) NSStatusItem *statusItem;
@property (strong) NSMenuItem *detailItem;
@property (assign) uint64_t prevUser, prevSys, prevIdle, prevNice;
@property (assign) uint64_t prevNetIn, prevNetOut, prevDiskBytes;
@property (assign) NSTimeInterval prevTime;
@end

@implementation YudiStatsApp

static uint64_t read_disk_bytes(void) {
    uint64_t total = 0;
    io_iterator_t it = 0;
    CFMutableDictionaryRef match = IOServiceMatching("IOBlockStorageDriver");
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, &it) == KERN_SUCCESS) {
        io_registry_entry_t entry;
        while ((entry = IOIteratorNext(it))) {
            CFDictionaryRef props = NULL;
            if (IORegistryEntryCreateCFProperties(entry, (CFMutableDictionaryRef *)&props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
                CFDictionaryRef stats = CFDictionaryGetValue(props, CFSTR("Statistics"));
                if (stats && CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
                    CFNumberRef r = CFDictionaryGetValue(stats, CFSTR("Bytes (Read)"));
                    CFNumberRef w = CFDictionaryGetValue(stats, CFSTR("Bytes (Write)"));
                    int64_t rv = 0, wv = 0;
                    if (r) CFNumberGetValue(r, kCFNumberSInt64Type, &rv);
                    if (w) CFNumberGetValue(w, kCFNumberSInt64Type, &wv);
                    total += (uint64_t)rv + (uint64_t)wv;
                }
                CFRelease(props);
            }
            IOObjectRelease(entry);
        }
        IOObjectRelease(it);
    }
    return total;
}

static void read_net_bytes(uint64_t *rxOut, uint64_t *txOut) {
    uint64_t rx = 0, tx = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_LINK) continue;
            if (p->ifa_flags & IFF_LOOPBACK) continue;
            struct if_data *d = (struct if_data *)p->ifa_data;
            if (d) { rx += d->ifi_ibytes; tx += d->ifi_obytes; }
        }
        freeifaddrs(ifa);
    }
    *rxOut = rx; *txOut = tx;
}

static NSString *fmt_rate(double bps) {
    if (bps >= 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.1fM", bps / (1024.0 * 1024.0)];
    if (bps >= 1024.0) return [NSString stringWithFormat:@"%.0fK", bps / 1024.0];
    return [NSString stringWithFormat:@"%.0fB", bps];
}

- (void)applicationDidFinishLaunching:(NSNotification *)n {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.statusItem.button.font = [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightMedium];
    NSMenu *menu = [[NSMenu alloc] init];
    self.detailItem = [[NSMenuItem alloc] initWithTitle:@"YudiStats Monitor" action:nil keyEquivalent:@""];
    [menu addItem:self.detailItem];
    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"退出 YudiStats" action:@selector(terminate:) keyEquivalent:@"q"];
    self.statusItem.menu = menu;

    self.prevTime = [NSDate timeIntervalSinceReferenceDate];
    read_net_bytes(&_prevNetIn, &_prevNetOut);
    self.prevDiskBytes = read_disk_bytes();
    [self tick];
    [NSTimer scheduledTimerWithTimeInterval:2.0 target:self selector:@selector(tick) userInfo:nil repeats:YES];
}

- (void)tick {
    NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
    double dt = now - self.prevTime;
    if (dt < 0.1) dt = 2.0;
    self.prevTime = now;

    // CPU
    double cpuPct = 0.0;
    host_cpu_load_info_data_t cpu;
    mach_msg_type_number_t cnt = HOST_CPU_LOAD_INFO_COUNT;
    if (host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&cpu, &cnt) == KERN_SUCCESS) {
        uint64_t u = cpu.cpu_ticks[CPU_STATE_USER], s = cpu.cpu_ticks[CPU_STATE_SYSTEM],
                 i = cpu.cpu_ticks[CPU_STATE_IDLE], ni = cpu.cpu_ticks[CPU_STATE_NICE];
        uint64_t du = u - self.prevUser, ds = s - self.prevSys, di = i - self.prevIdle, dni = ni - self.prevNice;
        uint64_t tot = du + ds + di + dni;
        if (tot > 0 && self.prevIdle > 0) cpuPct = 100.0 * (double)(du + ds + dni) / (double)tot;
        self.prevUser = u; self.prevSys = s; self.prevIdle = i; self.prevNice = ni;
    }

    // RAM
    uint64_t memTotal = 0; size_t sz = sizeof(memTotal);
    sysctlbyname("hw.memsize", &memTotal, &sz, NULL, 0);
    vm_size_t pg = 16384; host_page_size(mach_host_self(), &pg);
    vm_statistics64_data_t vm; mach_msg_type_number_t vcnt = HOST_VM_INFO64_COUNT;
    double usedGB = 0.0, totGB = memTotal / (1024.0 * 1024.0 * 1024.0);
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &vcnt) == KERN_SUCCESS) {
        uint64_t used = ((uint64_t)vm.active_count + vm.wire_count + vm.compressor_page_count) * pg;
        usedGB = used / (1024.0 * 1024.0 * 1024.0);
    }

    // SSD & Net
    uint64_t diskNow = read_disk_bytes();
    double diskRate = (diskNow >= self.prevDiskBytes) ? (double)(diskNow - self.prevDiskBytes) / dt : 0.0;
    self.prevDiskBytes = diskNow;

    uint64_t rxNow = 0, txNow = 0;
    read_net_bytes(&rxNow, &txNow);
    double rxRate = (rxNow >= self.prevNetIn) ? (double)(rxNow - self.prevNetIn) / dt : 0.0;
    double txRate = (txNow >= self.prevNetOut) ? (double)(txNow - self.prevNetOut) / dt : 0.0;
    self.prevNetIn = rxNow; self.prevNetOut = txNow;

    self.statusItem.button.title = [NSString stringWithFormat:@"C:%2.0f%% R:%.1fG D:%@ ↓%@ ↑%@",
                                    cpuPct, usedGB, fmt_rate(diskRate), fmt_rate(rxRate), fmt_rate(txRate)];
    self.detailItem.title = [NSString stringWithFormat:@"CPU %.1f%% | RAM %.2f/%.1f GB | SSD %@/s | Net ↓%@/s ↑%@/s",
                             cpuPct, usedGB, totGB, fmt_rate(diskRate), fmt_rate(rxRate), fmt_rate(txRate)];
}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        app.activationPolicy = NSApplicationActivationPolicyAccessory;
        YudiStatsApp *del = [[YudiStatsApp alloc] init];
        app.delegate = del;
        [app run];
    }
    return 0;
}
