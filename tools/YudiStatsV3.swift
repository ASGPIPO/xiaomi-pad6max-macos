import SwiftUI
import AppKit
import Darwin
import IOKit.ps

// MARK: - Live Telemetry Model

final class SystemStatsModel: ObservableObject {
    @Published var cpuPercent: Double = 0
    @Published var cpuUser: Double = 0
    @Published var cpuSys: Double = 0
    @Published var cpuHistory: [Double] = Array(repeating: 0, count: 40)
    @Published var loadAvg: String = "0.00 / 0.00 / 0.00"

    @Published var memPercent: Double = 0
    @Published var memUsedGB: Double = 0
    @Published var memTotalGB: Double = 12.0
    @Published var memAppGB: Double = 0
    @Published var memWiredGB: Double = 0
    @Published var memCompressedGB: Double = 0
    @Published var memSwapGB: Double = 0

    @Published var netDownKB: Double = 0
    @Published var netUpKB: Double = 0
    @Published var netTotalInGB: Double = 0
    @Published var netTotalOutMB: Double = 0
    @Published var netHistory: [Double] = Array(repeating: 0, count: 40)
    @Published var netIP: String = "--"
    @Published var netPacketsIn: UInt64 = 0
    @Published var netPacketsOut: UInt64 = 0
    @Published var netErrors: UInt64 = 0

    @Published var battPercent: Int = 100
    @Published var battExternal: Bool = false
    @Published var battCharging: Bool = false
    @Published var battWatts: Double = 0
    @Published var battVolts: Double = 0
    @Published var battAmps: Double = 0
    @Published var battTempC: Double = 0
    @Published var battCycles: Int = 0
    @Published var battHealth: Int = 100

    @Published var diskUsedGB: Double = 0
    @Published var diskTotalGB: Double = 0
    @Published var diskPercent: Int = 0
    @Published var uptimeText: String = "--"
    @Published var kernelRelease: String = "25.5.0"

    @Published var autoRotate: Bool = false
    @Published var displayAngle: Int = 0
    @Published var keepAwake: Bool = false
    @Published var mouseNaturalScroll: Bool = true
    @Published var trackpadNaturalScroll: Bool = true
    @Published var showDetails: Bool = true

    private var prevUser: UInt64 = 0
    private var prevSys: UInt64 = 0
    private var prevIdle: UInt64 = 0
    private var prevNice: UInt64 = 0
    private var hasPrevCPU = false

    private var prevInBytes: UInt64 = 0
    private var prevOutBytes: UInt64 = 0
    private var hasPrevNet = false

    private var caffeinateProc: Process?
    private var timer: Timer?
    var onStatusBarUpdate: ((String) -> Void)?

    private let rotateFlagPath = (NSHomeDirectory() as NSString).appendingPathComponent(".yudi_auto_rotate")

    init() {
        var uts = utsname()
        if uname(&uts) == 0 {
            let rel = withUnsafePointer(to: &uts.release) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) {
                    String(cString: $0)
                }
            }
            self.kernelRelease = rel
        }
        self.memTotalGB = Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824.0
        self.autoRotate = FileManager.default.fileExists(atPath: rotateFlagPath)
        let scrollDef = UserDefaults.standard.persistentDomain(forName: UserDefaults.globalDomain)?["com.apple.swipescrolldirection"] as? Bool ?? true
        self.mouseNaturalScroll = scrollDef
        self.trackpadNaturalScroll = scrollDef

        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    deinit {
        caffeinateProc?.terminate()
    }

    private static var mpLoaded = false

    private func loadMonitorPanel() {
        if !Self.mpLoaded {
            _ = dlopen("/System/Library/PrivateFrameworks/MonitorPanel.framework/MonitorPanel", RTLD_LAZY)
            Self.mpLoaded = true
        }
    }

    private func readDisplayAngle() -> Int {
        loadMonitorPanel()
        guard let mgrCls = NSClassFromString("MPDisplayMgr") as? NSObject.Type else { return 0 }
        let mgr = mgrCls.init()
        let displaysSel = NSSelectorFromString("displays")
        guard mgr.responds(to: displaysSel),
              let arr = mgr.perform(displaysSel)?.takeUnretainedValue() as? [NSObject] else { return 0 }
        let canSel = NSSelectorFromString("canChangeOrientation")
        let oriSel = NSSelectorFromString("orientation")
        for d in arr {
            if d.responds(to: canSel),
               let can = d.value(forKey: "canChangeOrientation") as? Bool, can,
               d.responds(to: oriSel),
               let ori = d.value(forKey: "orientation") as? Int {
                return ori
            }
        }
        return 0
    }

    func setDisplayAngle(_ angle: Int) {
        loadMonitorPanel()
        guard let mgrCls = NSClassFromString("MPDisplayMgr") as? NSObject.Type else { return }
        let mgr = mgrCls.init()
        let displaysSel = NSSelectorFromString("displays")
        guard mgr.responds(to: displaysSel),
              let arr = mgr.perform(displaysSel)?.takeUnretainedValue() as? [NSObject] else { return }
        let setOriSel = NSSelectorFromString("setOrientation:")
        typealias SetOriIMP = @convention(c) (AnyObject, Selector, Int32) -> Void
        for d in arr {
            if let can = d.value(forKey: "canChangeOrientation") as? Bool, can,
               d.responds(to: setOriSel),
               let method = class_getInstanceMethod(type(of: d), setOriSel) {
                let imp = unsafeBitCast(method_getImplementation(method), to: SetOriIMP.self)
                imp(d, setOriSel, Int32(angle))
                self.displayAngle = angle
                self.autoRotate = (angle != 0)
                break
            }
        }
    }

    func toggleAutoRotate() {
        let cur = readDisplayAngle()
        let next = (cur == 0 || cur == 180) ? 90 : 0
        setDisplayAngle(next)
        if next != 0 {
            FileManager.default.createFile(atPath: rotateFlagPath, contents: Data("\(next)\n".utf8))
        } else {
            try? FileManager.default.removeItem(atPath: rotateFlagPath)
        }
    }

    func toggleKeepAwake() {
        keepAwake.toggle()
        if keepAwake {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/caffeinate")
            p.arguments = ["-d", "-i"]
            try? p.run()
            caffeinateProc = p
        } else {
            caffeinateProc?.terminate()
            caffeinateProc = nil
        }
    }

    func toggleMouseScroll() {
        mouseNaturalScroll.toggle()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/defaults")
        p.arguments = ["write", "-g", "com.apple.swipescrolldirection", "-bool", mouseNaturalScroll ? "true" : "false"]
        try? p.run()
    }

    func toggleTrackpadScroll() {
        trackpadNaturalScroll.toggle()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/defaults")
        p.arguments = ["write", "com.apple.AppleMultitouchTrackpad", "TrackpadMomentumScroll", "-bool", trackpadNaturalScroll ? "true" : "false"]
        try? p.run()
    }

    func refresh() {
        sampleCPU()
        sampleMemory()
        sampleNetwork()
        sampleDisk()
        sampleUptime()
        sampleBattery()

        let downStr = netDownKB >= 1024 ? String(format: "%.1fM", netDownKB / 1024.0) : String(format: "%.0fK", netDownKB)
        let upStr = netUpKB >= 1024 ? String(format: "%.1fM", netUpKB / 1024.0) : String(format: "%.0fK", netUpKB)
        let title = String(format: "CPU %d%%  RAM %d%%  SSD %d%%  ↓%@ ↑%@", Int(cpuPercent.rounded()), Int(memPercent.rounded()), diskPercent, downStr, upStr)
        onStatusBarUpdate?(title)
    }

    private func sampleCPU() {
        var count = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info_data_t>.size / MemoryLayout<integer_t>.size)
        var info = host_cpu_load_info()
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, $0, &count)
            }
        }
        if kr == KERN_SUCCESS {
            let u = UInt64(info.cpu_ticks.0)
            let s = UInt64(info.cpu_ticks.1)
            let i = UInt64(info.cpu_ticks.2)
            let n = UInt64(info.cpu_ticks.3)
            if hasPrevCPU {
                let du = u &- prevUser
                let ds = s &- prevSys
                let di = i &- prevIdle
                let dn = n &- prevNice
                let tot = du + ds + di + dn
                if tot > 0 {
                    cpuUser = Double(du + dn) * 100.0 / Double(tot)
                    cpuSys = Double(ds) * 100.0 / Double(tot)
                    cpuPercent = min(100.0, cpuUser + cpuSys)
                    cpuHistory.removeFirst()
                    cpuHistory.append(cpuPercent)
                }
            }
            prevUser = u; prevSys = s; prevIdle = i; prevNice = n
            hasPrevCPU = true
        }
        var loads = [Double](repeating: 0, count: 3)
        if getloadavg(&loads, 3) == 3 {
            loadAvg = String(format: "%.2f / %.2f / %.2f", loads[0], loads[1], loads[2])
        }
    }

    private func sampleMemory() {
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &stats) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
            }
        }
        if kr == KERN_SUCCESS {
            let pageSize = Double(vm_kernel_page_size)
            let active = Double(stats.active_count) * pageSize
            let wired = Double(stats.wire_count) * pageSize
            let comp = Double(stats.compressor_page_count) * pageSize
            let internalPages = Double(stats.internal_page_count) * pageSize
            let purgeable = Double(stats.purgeable_count) * pageSize
            let app = max(0, internalPages - purgeable)
            let used = active + wired + comp
            memAppGB = app / 1_073_741_824.0
            memWiredGB = wired / 1_073_741_824.0
            memCompressedGB = comp / 1_073_741_824.0
            memUsedGB = used / 1_073_741_824.0
            memPercent = min(100.0, (memUsedGB / max(1.0, memTotalGB)) * 100.0)
        }
        var swap = xsw_usage()
        var sz = MemoryLayout<xsw_usage>.size
        if sysctlbyname("vm.swapusage", &swap, &sz, nil, 0) == 0 {
            memSwapGB = Double(swap.xsu_used) / 1_073_741_824.0
        }
    }

    private func sampleNetwork() {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return }
        defer { freeifaddrs(ifaddr) }

        var inB: UInt64 = 0, outB: UInt64 = 0
        var inP: UInt64 = 0, outP: UInt64 = 0, errs: UInt64 = 0
        var ipStr = "--"

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let name = String(cString: cur.pointee.ifa_name)
            if name == "en0", let addr = cur.pointee.ifa_addr {
                let fam = addr.pointee.sa_family
                if fam == UInt8(AF_LINK), let data = cur.pointee.ifa_data {
                    let ifd = data.assumingMemoryBound(to: if_data.self).pointee
                    inB = UInt64(ifd.ifi_ibytes)
                    outB = UInt64(ifd.ifi_obytes)
                    inP = UInt64(ifd.ifi_ipackets)
                    outP = UInt64(ifd.ifi_opackets)
                    errs = UInt64(ifd.ifi_ierrors) + UInt64(ifd.ifi_oerrors)
                } else if fam == UInt8(AF_INET) {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        ipStr = String(cString: host)
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }

        netIP = ipStr
        netTotalInGB = Double(inB) / 1_073_741_824.0
        netTotalOutMB = Double(outB) / 1_048_576.0
        netPacketsIn = inP
        netPacketsOut = outP
        netErrors = errs

        if hasPrevNet {
            let din = inB >= prevInBytes ? Double(inB - prevInBytes) : 0
            let dout = outB >= prevOutBytes ? Double(outB - prevOutBytes) : 0
            netDownKB = din / 1.5 / 1024.0
            netUpKB = dout / 1.5 / 1024.0
            netHistory.removeFirst()
            netHistory.append(netDownKB + netUpKB)
        }
        prevInBytes = inB
        prevOutBytes = outB
        hasPrevNet = true
    }

    private func sampleDisk() {
        var st = statfs()
        if statfs("/", &st) == 0 {
            let total = Double(st.f_blocks) * Double(st.f_bsize)
            let free = Double(st.f_bavail) * Double(st.f_bsize)
            let used = max(0, total - free)
            diskTotalGB = total / 1_000_000_000.0
            diskUsedGB = used / 1_000_000_000.0
            diskPercent = total > 0 ? Int((used * 100.0 / total).rounded()) : 0
        }
    }

    private func sampleUptime() {
        var bt = timeval()
        var sz = MemoryLayout<timeval>.size
        if sysctlbyname("kern.boottime", &bt, &sz, nil, 0) == 0 {
            let secs = max(0, Int(Date().timeIntervalSince1970) - bt.tv_sec)
            let h = secs / 3600
            let m = (secs % 3600) / 60
            uptimeText = h > 0 ? "\(h) 小时 \(m) 分钟" : "\(m) 分钟"
        }
    }

    private func sampleBattery() {
        guard let snap = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let list = IOPSCopyPowerSourcesList(snap)?.takeRetainedValue() as? [CFTypeRef],
              let first = list.first,
              let desc = IOPSGetPowerSourceDescription(snap, first)?.takeUnretainedValue() as? [String: Any] else {
            return
        }
        battPercent = desc[kIOPSCurrentCapacityKey as String] as? Int ?? 100
        let state = desc[kIOPSPowerSourceStateKey as String] as? String ?? ""
        battExternal = (state == kIOPSACPowerValue as String)
        battCharging = desc[kIOPSIsChargingKey as String] as? Bool ?? false

        // Read detailed voltage/current/temp from IORegistry AppleSmartBattery
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSmartBattery"))
        if service != 0 {
            defer { IOObjectRelease(service) }
            if let v = IORegistryEntryCreateCFProperty(service, "Voltage" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Int {
                battVolts = Double(v) / 1000.0
            }
            if let a = IORegistryEntryCreateCFProperty(service, "InstantAmperage" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Int {
                battAmps = Double(a) / 1000.0
            }
            if let t = IORegistryEntryCreateCFProperty(service, "Temperature" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Int {
                battTempC = Double(t) / 100.0
            }
            if let c = IORegistryEntryCreateCFProperty(service, "CycleCount" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Int {
                battCycles = c
            }
            battWatts = abs(battVolts * battAmps)
        }
    }
}

// MARK: - Sparkline View

struct SparklineView: View {
    let values: [Double]
    let maxVal: Double
    let color: Color

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let h = geo.size.height
            let cap = max(maxVal, values.max() ?? 1, 1)
            Path { path in
                for (i, v) in values.enumerated() {
                    let x = w * CGFloat(i) / CGFloat(max(1, values.count - 1))
                    let y = h - (h * CGFloat(min(v, cap) / cap))
                    if i == 0 { path.move(to: CGPoint(x: x, y: y)) }
                    else { path.addLine(to: CGPoint(x: x, y: y)) }
                }
            }
            .stroke(color, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
        }
    }
}

// MARK: - Dashboard Popover UI

struct DashboardView: View {
    @ObservedObject var model: SystemStatsModel

    var body: some View {
        VStack(spacing: 10) {
            // Header
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color.blue.opacity(0.18))
                        .frame(width: 30, height: 30)
                    Image(systemName: "ipad.landscape")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(.blue)
                }
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text("Xiaomi Pad 6 Max 14")
                            .font(.system(size: 13, weight: .semibold))
                        Text("v3.0")
                            .font(.system(size: 10, weight: .medium))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Color.primary.opacity(0.08))
                            .cornerRadius(4)
                    }
                    Text("macOS 27.3 · SM8475 yudi")
                        .font(.system(size: 10.5))
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button(action: { NSApp.terminate(nil) }) {
                    Image(systemName: "power")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(.secondary)
                        .frame(width: 24, height: 24)
                        .background(Color.primary.opacity(0.06))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
                .help("退出 YudiStats")
            }
            .padding(.horizontal, 4)

            // Row 1: CPU + RAM
            HStack(spacing: 8) {
                // CPU Card
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Label("处理器", systemImage: "cpu")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundColor(.secondary)
                        Spacer()
                        Text("\(Int(model.cpuPercent.rounded()))%")
                            .font(.system(size: 15, weight: .bold, design: .rounded))
                    }
                    SparklineView(values: model.cpuHistory, maxVal: 100, color: .blue)
                        .frame(height: 22)
                    Divider().opacity(0.4)
                    statRow("负载", model.loadAvg)
                    statRow("占比", String(format: "用户 %.0f%% · 系统 %.0f%%", model.cpuUser, model.cpuSys))
                    statRow("架构", "SM8475 · 8 核")
                }
                .padding(10)
                .background(Color.primary.opacity(0.045))
                .cornerRadius(12)

                // RAM Card
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Label("内存", systemImage: "memorychip")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundColor(.secondary)
                        Spacer()
                        Text("\(Int(model.memPercent.rounded()))%")
                            .font(.system(size: 15, weight: .bold, design: .rounded))
                    }
                    ProgressView(value: model.memPercent, total: 100)
                        .tint(model.memPercent > 85 ? .orange : .green)
                    HStack {
                        Text(String(format: "%.1f / %.1f GB", model.memUsedGB, model.memTotalGB))
                            .font(.system(size: 10))
                            .foregroundColor(.secondary)
                        Spacer()
                        Text(model.memPercent > 85 ? "● 偏高" : "● 正常")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundColor(model.memPercent > 85 ? .orange : .green)
                    }
                    Divider().opacity(0.4)
                    statRow("应用内存", String(format: "%.1f GB", model.memAppGB))
                    statRow("联动内存", String(format: "%.1f GB", model.memWiredGB))
                    statRow("压缩 / 交换", String(format: "%.1fG / %.1fG", model.memCompressedGB, model.memSwapGB))
                }
                .padding(10)
                .background(Color.primary.opacity(0.045))
                .cornerRadius(12)
            }

            // Row 2: Wi-Fi Card
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Label("Wi-Fi", systemImage: "wifi")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.blue)
                    Spacer()
                    Text(String(format: "累计 ↓ %.2f GB · ↑ %.0f MB", model.netTotalInGB, model.netTotalOutMB))
                        .font(.system(size: 10))
                        .foregroundColor(.secondary)
                }
                HStack(alignment: .center) {
                    Text(String(format: "↓ %.0f KB/s", model.netDownKB))
                        .font(.system(size: 13, weight: .bold, design: .rounded))
                    Text(String(format: "↑ %.0f KB/s", model.netUpKB))
                        .font(.system(size: 13, weight: .bold, design: .rounded))
                        .padding(.leading, 8)
                    Spacer()
                    SparklineView(values: model.netHistory, maxVal: 500, color: .cyan)
                        .frame(width: 90, height: 18)
                }
                Divider().opacity(0.4)
                statRow("接口", "en0 · \(model.netIP)")
                statRow("报文", "收 \(model.netPacketsIn) · 发 \(model.netPacketsOut) · 错 \(model.netErrors)")
            }
            .padding(10)
            .background(Color.primary.opacity(0.045))
            .cornerRadius(12)

            // Row 3: Battery / Power Card
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Label(model.battExternal ? "外部供电 · \(model.battPercent)%" : "电池供电 · \(model.battPercent)%",
                          systemImage: model.battExternal ? "bolt.fill" : "battery.75")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.green)
                    Spacer()
                    Text(String(format: "⚡ %.1f W", model.battWatts))
                        .font(.system(size: 10.5, weight: .semibold, design: .rounded))
                        .padding(.horizontal, 7).padding(.vertical, 2)
                        .background(Color.green.opacity(0.16))
                        .cornerRadius(6)
                }
                ProgressView(value: Double(model.battPercent), total: 100)
                    .tint(.green)
                Divider().opacity(0.4)
                statRow("电压 / 电流", String(format: "%.2f V · %.2f A", model.battVolts, model.battAmps))
                statRow("电池", String(format: "循环 %d 次 · %.1f°C", model.battCycles, model.battTempC))
            }
            .padding(10)
            .background(Color.primary.opacity(0.045))
            .cornerRadius(12)

            // Row 4: Hardware & System (collapsible)
            if model.showDetails {
                VStack(alignment: .leading, spacing: 5) {
                    Label("硬件与系统", systemImage: "desktopcomputer")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.blue)
                    statRow("GPU", "Adreno 730v3 · NativeMetal V2")
                    statRow("屏幕", "2880×1800 · 120 Hz")
                    statRow("存储", String(format: "%.1f / %.0f GB (%d%%)", model.diskUsedGB, model.diskTotalGB, model.diskPercent))
                    statRow("运行", model.uptimeText)
                    statRow("系统", "XNU \(model.kernelRelease) · 26C5035r")
                }
                .padding(10)
                .background(Color.primary.opacity(0.045))
                .cornerRadius(12)
            }

            Button(action: { withAnimation(.easeInOut(duration: 0.15)) { model.showDetails.toggle() } }) {
                HStack(spacing: 4) {
                    Image(systemName: model.showDetails ? "chevron.up" : "chevron.down")
                    Text(model.showDetails ? "收起详细参数" : "展开详细参数")
                }
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)

            // Row 5: 4 Control Center style circular toggles
            HStack(spacing: 14) {
                quickToggle(icon: "rectangle.portrait.rotate", title: model.displayAngle == 0 ? "屏幕旋转" : "竖屏 \(model.displayAngle)°", active: model.autoRotate, action: model.toggleAutoRotate)
                quickToggle(icon: "cup.and.saucer.fill", title: "保持唤醒", active: model.keepAwake, action: model.toggleKeepAwake)
                quickToggle(icon: "computermouse", title: "鼠标反向", active: !model.mouseNaturalScroll, action: model.toggleMouseScroll)
                quickToggle(icon: "hand.point.up.left", title: "触控板反向", active: !model.trackpadNaturalScroll, action: model.toggleTrackpadScroll)
            }
            .padding(.vertical, 4)
        }
        .padding(12)
        .frame(width: 344)
    }

    private func statRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 10.5)).foregroundColor(.secondary)
            Spacer()
            Text(v).font(.system(size: 10.5, weight: .medium, design: .monospaced))
        }
    }

    private func quickToggle(icon: String, title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 5) {
                ZStack {
                    Circle()
                        .fill(active ? Color.blue : Color.primary.opacity(0.08))
                        .frame(width: 38, height: 38)
                    Image(systemName: icon)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(active ? .white : .primary)
                }
                Text(title)
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.plain)
    }
}

// MARK: - App Delegate (Menu Bar + NSPopover)

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private let model = SystemStatsModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            btn.font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)
            btn.title = "CPU --%  RAM --%"
            btn.action = #selector(togglePopover(_:))
            btn.target = self
        }

        popover = NSPopover()
        popover.behavior = .transient
        popover.animates = true
        popover.contentViewController = NSHostingController(rootView: DashboardView(model: model))

        model.onStatusBarUpdate = { [weak self] text in
            DispatchQueue.main.async {
                self?.statusItem.button?.title = text
            }
        }
        model.refresh()
    }

    @objc private func togglePopover(_ sender: Any?) {
        guard let btn = statusItem.button else { return }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            popover.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
