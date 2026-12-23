#import <Cocoa/Cocoa.h>
#import <mach/mach.h>
#import <sys/sysctl.h>
#import <sys/mount.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <arpa/inet.h>
#import <dlfcn.h>

@interface MPDisplay : NSObject
@property (readonly) uint32_t displayID;
@property (readonly) int orientation;
@property (readonly) BOOL canChangeOrientation;
- (void)setOrientation:(int)angle;
@end

@interface MPDisplayMgr : NSObject
- (NSArray<MPDisplay *> *)displays;
@end

@interface YudiBarView : NSView
@property (assign) int cpuPct;
@property (assign) int ramPct;
@property (assign) int ssdPct;
@property (copy) NSString *txStr;
@property (copy) NSString *rxStr;
@end

@implementation YudiBarView
- (void)drawRect:(NSRect)dirtyRect {
    BOOL dark = [self.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua, NSAppearanceNameDarkAqua]] == NSAppearanceNameDarkAqua;
    NSColor *fg = dark ? [NSColor whiteColor] : [NSColor blackColor];
    NSColor *sub = dark ? [NSColor colorWithWhite:0.85 alpha:0.85] : [NSColor colorWithWhite:0.2 alpha:0.85];

    NSDictionary *lblAttr = @{
        NSFontAttributeName: [NSFont systemFontOfSize:7.5 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: sub
    };
    NSDictionary *valAttr = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: fg
    };
    NSMutableParagraphStyle *rStyle = [[NSMutableParagraphStyle alloc] init];
    rStyle.alignment = NSTextAlignmentRight;
    NSDictionary *netAttr = @{
        NSFontAttributeName: [NSFont monospacedDigitSystemFontOfSize:9.0 weight:NSFontWeightRegular],
        NSForegroundColorAttributeName: fg,
        NSParagraphStyleAttributeName: rStyle
    };

    // Column 1: CPU
    [@"CPU" drawAtPoint:NSMakePoint(4, 13.0) withAttributes:lblAttr];
    [[NSString stringWithFormat:@"%d%%", self.cpuPct] drawAtPoint:NSMakePoint(4, 1.5) withAttributes:valAttr];

    // Column 2: RAM
    [@"RAM" drawAtPoint:NSMakePoint(40, 13.0) withAttributes:lblAttr];
    [[NSString stringWithFormat:@"%d%%", self.ramPct] drawAtPoint:NSMakePoint(40, 1.5) withAttributes:valAttr];

    // Column 3: SSD
    [@"SSD" drawAtPoint:NSMakePoint(78, 13.0) withAttributes:lblAttr];
    [[NSString stringWithFormat:@"%d%%", self.ssdPct] drawAtPoint:NSMakePoint(78, 1.5) withAttributes:valAttr];

    // Column 4: Two stacked dots (Up=dark/fg, Down=blue) + stacked speeds
    NSBezierPath *upDot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(118, 12.5, 5.5, 5.5)];
    [fg setFill];
    [upDot fill];

    NSBezierPath *dnDot = [NSBezierPath bezierPathWithOvalInRect:NSMakeRect(118, 4.0, 5.5, 5.5)];
    [[NSColor colorWithRed:0.12 green:0.52 blue:0.98 alpha:1.0] setFill];
    [dnDot fill];

    [(self.txStr ?: @"0 KB/s") drawInRect:NSMakeRect(126, 10.5, 52, 11) withAttributes:netAttr];
    [(self.rxStr ?: @"0 KB/s") drawInRect:NSMakeRect(126, 1.5, 52, 11) withAttributes:netAttr];
}
@end

@interface YudiStatsApp : NSObject <NSApplicationDelegate>
@property (strong) NSStatusItem *statusItem;
@property (strong) NSStatusItem *flipItem;
@property (strong) NSStatusItem *kbdItem;
@property (strong) YudiBarView *barView;
@property (strong) NSMenuItem *detailItem;
@property (strong) NSMenuItem *ipItem;
@property (assign) uint64_t prevUser, prevSys, prevIdle, prevNice;
@property (assign) uint64_t prevNetIn, prevNetOut;
@property (assign) NSTimeInterval prevTime;
@end

@implementation YudiStatsApp

static void read_net_bytes(uint64_t *rxOut, uint64_t *txOut, NSString **ipOut) {
    uint64_t rx = 0, tx = 0;
    NSString *ip = @"未连接";
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr) continue;
            if (p->ifa_flags & IFF_LOOPBACK) continue;
            if (p->ifa_addr->sa_family == AF_LINK) {
                struct if_data *d = (struct if_data *)p->ifa_data;
                if (d) { rx += d->ifi_ibytes; tx += d->ifi_obytes; }
            } else if (p->ifa_addr->sa_family == AF_INET && p->ifa_name && strcmp(p->ifa_name, "en0") == 0) {
                char buf[INET_ADDRSTRLEN] = {0};
                struct sockaddr_in *sin = (struct sockaddr_in *)p->ifa_addr;
                if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                    ip = [NSString stringWithUTF8String:buf];
                }
            }
        }
        freeifaddrs(ifa);
    }
    *rxOut = rx; *txOut = tx;
    if (ipOut) *ipOut = ip;
}

static NSString *fmt_net(double bps) {
    if (bps >= 1024.0 * 1024.0) return [NSString stringWithFormat:@"%.1f MB/s", bps / (1024.0 * 1024.0)];
    return [NSString stringWithFormat:@"%.0f KB/s", bps / 1024.0];
}

- (void)setDisplayAngle:(int)angle {
    static void *mpHandle = NULL;
    if (!mpHandle) mpHandle = dlopen("/System/Library/PrivateFrameworks/MonitorPanel.framework/MonitorPanel", RTLD_LAZY);
    Class cls = NSClassFromString(@"MPDisplayMgr");
    if (!cls) return;
    MPDisplayMgr *mgr = [[cls alloc] init];
    for (MPDisplay *d in [mgr displays]) {
        if (d.canChangeOrientation) {
            [d setOrientation:angle];
            break;
        }
    }
}

- (void)togglePortraitPadMode:(id)sender {
    static void *mpHandle = NULL;
    if (!mpHandle) mpHandle = dlopen("/System/Library/PrivateFrameworks/MonitorPanel.framework/MonitorPanel", RTLD_LAZY);
    Class cls = NSClassFromString(@"MPDisplayMgr");
    if (!cls) return;
    MPDisplayMgr *mgr = [[cls alloc] init];
    for (MPDisplay *d in [mgr displays]) {
        if (d.canChangeOrientation) {
            int next = (d.orientation == 0 || d.orientation == 180) ? 90 : 0;
            [d setOrientation:next];
            break;
        }
    }
}

- (void)rotateTo0:(id)sender   { [self setDisplayAngle:0]; }
- (void)rotateTo90:(id)sender  { [self setDisplayAngle:90]; }
- (void)rotateTo180:(id)sender { [self setDisplayAngle:180]; }
- (void)rotateTo270:(id)sender { [self setDisplayAngle:270]; }

- (void)toggleVirtualKeyboard:(id)sender {
    NSTask *t = [[NSTask alloc] init];
    t.launchPath = @"/bin/bash";
    t.arguments = @[@"-c",
        @"if pgrep -f 'Assistive Control' >/dev/null; then "
        "defaults write com.apple.universalaccess virtualKeyboardOnOff -bool false; "
        "killall 'Assistive Control' 2>/dev/null || true; "
        "else "
        "defaults write com.apple.universalaccess virtualKeyboardOnOff -bool true; "
        "defaults write com.apple.universalaccess virtualKeyboardAutoCapitalization -bool true; "
        "defaults write com.apple.universalaccess virtualKeyboardAutoSpacing -bool true; "
        "launchctl kickstart -k gui/$(id -u)/com.apple.AssistiveControl 2>/dev/null || "
        "open '/System/Library/Input Methods/Assistive Control.app'; "
        "fi"];
    [t launch];
}

- (void)applicationDidFinishLaunching:(NSNotification *)n {
    // 1. Direct visible top-bar button: ⌨️ Pad Virtual Keyboard (one tap)
    self.kbdItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.kbdItem.button.title = @"⌨️";
    self.kbdItem.button.toolTip = @"Pad 虚拟键盘（点击呼出 / 收起）";
    self.kbdItem.button.target = self;
    self.kbdItem.button.action = @selector(toggleVirtualKeyboard:);

    // 2. Direct visible top-bar button: 🔄 Flip Pad Mode (one tap 0° ↔ 90°)
    self.flipItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.flipItem.button.title = @"🔄";
    self.flipItem.button.toolTip = @"翻转 Pad 模式（点击切换横屏 ↔ 竖屏）";
    self.flipItem.button.target = self;
    self.flipItem.button.action = @selector(togglePortraitPadMode:);

    // 3. Compact 2-row hardware stats bar (CPU | RAM | SSD | Up/Down)
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:182.0];
    self.barView = [[YudiBarView alloc] initWithFrame:NSMakeRect(0, 0, 182, 22)];
    [self.statusItem.button addSubview:self.barView];

    NSMenu *menu = [[NSMenu alloc] init];
    self.detailItem = [[NSMenuItem alloc] initWithTitle:@"YudiStats 2.2 (NativeMetal)" action:nil keyEquivalent:@""];
    self.ipItem = [[NSMenuItem alloc] initWithTitle:@"Wi-Fi IP: ..." action:nil keyEquivalent:@""];
    [menu addItem:self.detailItem];
    [menu addItem:self.ipItem];
    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *vk = [[NSMenuItem alloc] initWithTitle:@"⌨️ Pad 虚拟键盘（呼出 / 收起）" action:@selector(toggleVirtualKeyboard:) keyEquivalent:@"k"];
    vk.target = self;
    [menu addItem:vk];

    NSMenuItem *flip = [[NSMenuItem alloc] initWithTitle:@"🔄 翻转 Pad 模式（横屏 ↔ 竖屏）" action:@selector(togglePortraitPadMode:) keyEquivalent:@"r"];
    flip.target = self;
    [menu addItem:flip];

    NSMenuItem *rotSub = [[NSMenuItem alloc] initWithTitle:@"📐 指定旋转角度" action:nil keyEquivalent:@""];
    NSMenu *rotMenu = [[NSMenu alloc] init];
    NSMenuItem *r0 = [[NSMenuItem alloc] initWithTitle:@"0° 标准横屏" action:@selector(rotateTo0:) keyEquivalent:@""]; r0.target = self; [rotMenu addItem:r0];
    NSMenuItem *r90 = [[NSMenuItem alloc] initWithTitle:@"90° 竖屏（Pad 模式）" action:@selector(rotateTo90:) keyEquivalent:@""]; r90.target = self; [rotMenu addItem:r90];
    NSMenuItem *r180 = [[NSMenuItem alloc] initWithTitle:@"180° 倒置横屏" action:@selector(rotateTo180:) keyEquivalent:@""]; r180.target = self; [rotMenu addItem:r180];
    NSMenuItem *r270 = [[NSMenuItem alloc] initWithTitle:@"270° 反向竖屏" action:@selector(rotateTo270:) keyEquivalent:@""]; r270.target = self; [rotMenu addItem:r270];
    rotSub.submenu = rotMenu;
    [menu addItem:rotSub];

    [menu addItem:[NSMenuItem separatorItem]];
    [menu addItemWithTitle:@"退出 YudiStats" action:@selector(terminate:) keyEquivalent:@"q"];
    self.statusItem.menu = menu;

    self.prevTime = [NSDate timeIntervalSinceReferenceDate];
    read_net_bytes(&_prevNetIn, &_prevNetOut, NULL);
    [self tick];
    [NSTimer scheduledTimerWithTimeInterval:1.5 target:self selector:@selector(tick) userInfo:nil repeats:YES];
}

- (void)tick {
    NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
    double dt = now - self.prevTime;
    if (dt < 0.2) dt = 1.5;
    self.prevTime = now;

    // CPU %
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

    // RAM %
    uint64_t memTotal = 0; size_t sz = sizeof(memTotal);
    sysctlbyname("hw.memsize", &memTotal, &sz, NULL, 0);
    vm_size_t pg = 16384; host_page_size(mach_host_self(), &pg);
    vm_statistics64_data_t vm; mach_msg_type_number_t vcnt = HOST_VM_INFO64_COUNT;
    double usedGB = 0.0, totGB = memTotal / (1024.0 * 1024.0 * 1024.0);
    int ramPct = 0;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &vcnt) == KERN_SUCCESS && memTotal > 0) {
        uint64_t used = ((uint64_t)vm.active_count + vm.wire_count + vm.compressor_page_count) * pg;
        usedGB = used / (1024.0 * 1024.0 * 1024.0);
        ramPct = (int)llround(100.0 * (double)used / (double)memTotal);
        if (ramPct > 100) ramPct = 100;
    }

    // SSD Used % (/System/Volumes/Data)
    int ssdPct = 0;
    double ssdUsedGB = 0.0, ssdTotGB = 0.0;
    struct statfs fs;
    if (statfs("/System/Volumes/Data", &fs) == 0 || statfs("/", &fs) == 0) {
        double tot = (double)fs.f_blocks * (double)fs.f_bsize;
        double avail = (double)fs.f_bavail * (double)fs.f_bsize;
        if (tot > 0) {
            ssdTotGB = tot / 1e9;
            ssdUsedGB = (tot - avail) / 1e9;
            ssdPct = (int)llround(100.0 * (tot - avail) / tot);
        }
    }

    // Net Up/Down
    uint64_t rxNow = 0, txNow = 0;
    NSString *ip = @"";
    read_net_bytes(&rxNow, &txNow, &ip);
    double rxRate = (rxNow >= self.prevNetIn) ? (double)(rxNow - self.prevNetIn) / dt : 0.0;
    double txRate = (txNow >= self.prevNetOut) ? (double)(txNow - self.prevNetOut) / dt : 0.0;
    self.prevNetIn = rxNow; self.prevNetOut = txNow;

    self.barView.cpuPct = (int)llround(cpuPct);
    self.barView.ramPct = ramPct;
    self.barView.ssdPct = ssdPct;
    self.barView.txStr = fmt_net(txRate);
    self.barView.rxStr = fmt_net(rxRate);
    [self.barView setNeedsDisplay:YES];

    self.detailItem.title = [NSString stringWithFormat:@"CPU %d%% | RAM %.1f/%.1fG (%d%%) | SSD %.0f/%.0fG (%d%%)",
                             (int)llround(cpuPct), usedGB, totGB, ramPct, ssdUsedGB, ssdTotGB, ssdPct];
    self.ipItem.title = [NSString stringWithFormat:@"Wi-Fi: %@ | ↑%@ ↓%@", ip, self.barView.txStr, self.barView.rxStr];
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
