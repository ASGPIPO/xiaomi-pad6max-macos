import SwiftUI
import AppKit
import CoreWLAN
import Darwin
import IOKit
import IOKit.ps

// MARK: - Live Telemetry Model (v3.3: ultra-low idle CPU + live CoreWLAN & IORegistry GPU)

final class SystemStatsModel: ObservableObject {
    var cpuPercent: Double = 0
    var cpuUser: Double = 0
    var cpuSys: Double = 0
    var cpuHistory: [Double] = Array(repeating: 0, count: 40)
    var loadAvg: String = "0.00 / 0.00 / 0.00"

    var memPercent: Double = 0
    var memUsedGB: Double = 0
    var memTotalGB: Double = 12.0
    var memAppGB: Double = 0
    var memWiredGB: Double = 0
    var memCompressedGB: Double = 0
    var memSwapGB: Double = 0

    var netDownKB: Double = 0
    var netUpKB: Double = 0
    var netTotalInGB: Double = 0
    var netTotalOutMB: Double = 0
    var netHistory: [Double] = Array(repeating: 0, count: 40)
    var netIP: String = "--"
    var netWifiInfo: String = "en0"
    var netPacketsIn: UInt64 = 0
    var netPacketsOut: UInt64 = 0
    var netErrors: UInt64 = 0

    var battPercent: Int = 100
    var battExternal: Bool = false
    var battCharging: Bool = false
    var battWatts: Double = 0
    var battVolts: Double = 0
    var battAmps: Double = 0
    var battTempC: Double = 0
    var battCycles: Int = 0
    var battHealth: Int = 100

    var diskUsedGB: Double = 0
    var diskTotalGB: Double = 0
    var diskPercent: Int = 0
    var uptimeText: String = "--"
    var kernelRelease: String = "25.5.0"
    var cpuBrand: String = "Snapdragon 8+ Gen 1 · 8 核"
    var gpuModel: String = "Adreno 730 · NativeMetal"
    var displayInfo: String = "2880×1800 · 120 Hz"

    var autoRotate: Bool = false
    var displayAngle: Int = 0
    var keepAwake: Bool = false
    var mouseNaturalScroll: Bool = true
    var trackpadNaturalScroll: Bool = true
    var showDetails: Bool = true

    var isPopoverVisible: Bool = false {
        didSet {
            if isPopoverVisible != oldValue {
                rescheduleTimer()
                if isPopoverVisible {
                    refresh(forceFull: true)
                }
            }
        }
    }

    private var prevUser: UInt64 = 0
    private var prevSys: UInt64 = 0
    private var prevIdle: UInt64 = 0
    private var prevNice: UInt64 = 0
    private var hasPrevCPU = false

    private var prevInBytes: UInt64 = 0
    private var prevOutBytes: UInt64 = 0
    private var prevNetTime: CFAbsoluteTime = 0
    private var hasPrevNet = false
    private var lastDiskTime: CFAbsoluteTime = 0
    private var lastBattTime: CFAbsoluteTime = 0
    private var lastMenuBarTitle: String = ""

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
        var brandBuf = [CChar](repeating: 0, count: 128)
        var brandSz = brandBuf.count
        if sysctlbyname("machdep.cpu.brand_string", &brandBuf, &brandSz, nil, 0) == 0 {
            let b = String(cString: brandBuf).trimmingCharacters(in: .whitespacesAndNewlines)
            if !b.isEmpty && b != "ARM processor" {
                self.cpuBrand = "\(b) · 8 核"
            }
        }
        self.memTotalGB = Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824.0
        self.gpuModel = Self.detectGpuModel()
        self.autoRotate = FileManager.default.fileExists(atPath: rotateFlagPath)
        let scrollDef = UserDefaults.standard.persistentDomain(forName: UserDefaults.globalDomain)?["com.apple.swipescrolldirection"] as? Bool ?? true
        self.mouseNaturalScroll = scrollDef
        self.trackpadNaturalScroll = scrollDef

        refresh(forceFull: true)
        rescheduleTimer()
    }

    deinit {
        timer?.invalidate()
        caffeinateProc?.terminate()
    }

    private func rescheduleTimer() {
        timer?.invalidate()
        // 3.0s low-power polling when popover is closed, 1.5s live refresh when open
        let interval: TimeInterval = isPopoverVisible ? 1.5 : 3.0
        let t = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            self?.refresh(forceFull: false)
        }
        t.tolerance = isPopoverVisible ? 0.2 : 0.6
        RunLoop.main.add(t, forMode: .common)
        timer = t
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
                if angle != 0 {
                    FileManager.default.createFile(atPath: rotateFlagPath, contents: Data("\(angle)\n".utf8))
                } else {
                    try? FileManager.default.removeItem(atPath: rotateFlagPath)
                }
                notifyUI()
                break
            }
        }
    }

    func toggleAutoRotate() {
        let cur = readDisplayAngle()
        let next = (cur == 0 || cur == 180) ? 90 : 0
        setDisplayAngle(next)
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
        notifyUI()
    }

    func toggleMouseScroll() {
        mouseNaturalScroll.toggle()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/defaults")
        p.arguments = ["write", "-g", "com.apple.swipescrolldirection", "-bool", mouseNaturalScroll ? "true" : "false"]
        try? p.run()
        notifyUI()
    }

    func toggleTrackpadScroll() {
        trackpadNaturalScroll.toggle()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/defaults")
        p.arguments = ["write", "com.apple.AppleMultitouchTrackpad", "TrackpadMomentumScroll", "-bool", trackpadNaturalScroll ? "true" : "false"]
        try? p.run()
        notifyUI()
    }

    func toggleDetails() {
        showDetails.toggle()
        notifyUI()
    }

    private func notifyUI() {
        if isPopoverVisible {
            objectWillChange.send()
        }
    }

    func refresh(forceFull: Bool = false) {
        let now = CFAbsoluteTimeGetCurrent()
        sampleCPU(recordHistory: isPopoverVisible || forceFull)
        sampleMemory()
        sampleNetwork(now: now, recordHistory: isPopoverVisible || forceFull)

        if forceFull || (now - lastDiskTime) >= 30.0 {
            sampleDisk()
            lastDiskTime = now
        }
        if isPopoverVisible || forceFull {
            sampleUptime()
            sampleWifiInfo()
            sampleDisplayInfo()
            if forceFull || (now - lastBattTime) >= 6.0 {
                sampleBattery()
                lastBattTime = now
            }
            displayAngle = readDisplayAngle()
            autoRotate = (displayAngle != 0)
        }

        let downStr = netDownKB >= 1024 ? String(format: "%.1fM", netDownKB / 1024.0) : String(format: "%.0fK", netDownKB)
        let upStr = netUpKB >= 1024 ? String(format: "%.1fM", netUpKB / 1024.0) : String(format: "%.0fK", netUpKB)
        let title = String(format: "CPU %d%%  RAM %d%%  SSD %d%%  ↓%@ ↑%@", Int(cpuPercent.rounded()), Int(memPercent.rounded()), diskPercent, downStr, upStr)
        if title != lastMenuBarTitle {
            lastMenuBarTitle = title
            onStatusBarUpdate?(title)
        }

        // Single batched SwiftUI update ONLY when the popover is actually visible!
        if isPopoverVisible {
            objectWillChange.send()
        }
    }

    private func sampleCPU(recordHistory: Bool) {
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
                    if recordHistory {
                        cpuHistory.removeFirst()
                        cpuHistory.append(cpuPercent)
                    }
                }
            }
            prevUser = u; prevSys = s; prevIdle = i; prevNice = n
            hasPrevCPU = true
        }
        if recordHistory {
            var loads = [Double](repeating: 0, count: 3)
            if getloadavg(&loads, 3) == 3 {
                loadAvg = String(format: "%.2f / %.2f / %.2f", loads[0], loads[1], loads[2])
            }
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
        if isPopoverVisible {
            var swap = xsw_usage()
            var sz = MemoryLayout<xsw_usage>.size
            if sysctlbyname("vm.swapusage", &swap, &sz, nil, 0) == 0 {
                memSwapGB = Double(swap.xsu_used) / 1_073_741_824.0
            }
        }
    }

    private func sampleNetwork(now: CFAbsoluteTime, recordHistory: Bool) {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return }
        defer { freeifaddrs(ifaddr) }

        var inB: UInt64 = 0, outB: UInt64 = 0
        var inP: UInt64 = 0, outP: UInt64 = 0, errs: UInt64 = 0
        var ipStr = "--"

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            if let namePtr = cur.pointee.ifa_name, strcmp(namePtr, "en0") == 0, let addr = cur.pointee.ifa_addr {
                let fam = addr.pointee.sa_family
                if fam == UInt8(AF_LINK), let data = cur.pointee.ifa_data {
                    let ifd = data.assumingMemoryBound(to: if_data.self).pointee
                    inB = UInt64(ifd.ifi_ibytes)
                    outB = UInt64(ifd.ifi_obytes)
                    inP = UInt64(ifd.ifi_ipackets)
                    outP = UInt64(ifd.ifi_opackets)
                    errs = UInt64(ifd.ifi_ierrors) + UInt64(ifd.ifi_oerrors)
                } else if recordHistory && fam == UInt8(AF_INET) {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        ipStr = String(cString: host)
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }

        if recordHistory {
            netIP = ipStr
            netTotalInGB = Double(inB) / 1_073_741_824.0
            netTotalOutMB = Double(outB) / 1_048_576.0
            netPacketsIn = inP
            netPacketsOut = outP
            netErrors = errs
        }

        if hasPrevNet {
            let dt = max(0.5, now - prevNetTime)
            let din = inB >= prevInBytes ? Double(inB - prevInBytes) : 0
            let dout = outB >= prevOutBytes ? Double(outB - prevOutBytes) : 0
            netDownKB = din / dt / 1024.0
            netUpKB = dout / dt / 1024.0
            if recordHistory {
                netHistory.removeFirst()
                netHistory.append(netDownKB + netUpKB)
            }
        }
        prevInBytes = inB
        prevOutBytes = outB
        prevNetTime = now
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

    private static func detectGpuModel() -> String {
        let matching = IOServiceMatching("IOAccelerator")
        var iter: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iter) == KERN_SUCCESS else {
            return "Adreno 730 · NativeMetal"
        }
        defer { IOObjectRelease(iter) }
        var svc = IOIteratorNext(iter)
        while svc != 0 {
            defer { IOObjectRelease(svc); svc = IOIteratorNext(iter) }
            if let prop = IORegistryEntryCreateCFProperty(svc, "model" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() {
                if let s = prop as? String, !s.isEmpty {
                    return "\(s) · NativeMetal"
                } else if let d = prop as? Data, let s = String(data: d, encoding: .utf8)?.trimmingCharacters(in: CharacterSet(charactersIn: "\0 \n")), !s.isEmpty {
                    return "\(s) · NativeMetal"
                }
            }
        }
        return "Adreno 730 · NativeMetal"
    }

    private func sampleWifiInfo() {
        guard let iface = CWWiFiClient.shared().interface() else {
            netWifiInfo = "en0 · \(netIP)"
            return
        }
        let rssi = iface.rssiValue()
        let ch = iface.wlanChannel()
        var parts: [String] = []
        if let ssid = iface.ssid(), !ssid.isEmpty {
            parts.append(ssid)
        }
        if let c = ch {
            let band = c.channelBand == .band5GHz ? "5GHz" : (c.channelBand == .band2GHz ? "2.4GHz" : "6GHz")
            parts.append("\(band) Ch\(c.channelNumber)")
        }
        if rssi != 0 {
            parts.append("\(rssi) dBm")
        }
        netWifiInfo = parts.isEmpty ? "en0 · \(netIP)" : parts.joined(separator: " · ")
    }

    private func sampleDisplayInfo() {
        let did = CGMainDisplayID()
        if let mode = CGDisplayCopyDisplayMode(did) {
            let w = mode.pixelWidth
            let h = mode.pixelHeight
            let hz = mode.refreshRate > 1 ? Int(mode.refreshRate.rounded()) : 120
            displayInfo = "\(w)×\(h) · \(hz) Hz"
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
                        Text("v3.3")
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
                    statRow("芯片", model.cpuBrand)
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
                statRow("无线", model.netWifiInfo)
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
                    statRow("GPU", model.gpuModel)
                    statRow("屏幕", "\(model.displayInfo) (\(model.displayAngle)°)")
                    statRow("存储", String(format: "%.1f / %.0f GB (%d%%)", model.diskUsedGB, model.diskTotalGB, model.diskPercent))
                    statRow("运行", model.uptimeText)
                    statRow("系统", "XNU \(model.kernelRelease) · 26C5035r")
                }
                .padding(10)
                .background(Color.primary.opacity(0.045))
                .cornerRadius(12)
            }

            Button(action: { withAnimation(.easeInOut(duration: 0.15)) { model.toggleDetails() } }) {
                HStack(spacing: 4) {
                    Image(systemName: model.showDetails ? "chevron.up" : "chevron.down")
                    Text(model.showDetails ? "收起详细参数" : "展开详细参数")
                }
                .font(.system(size: 10.5, weight: .medium))
                .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)

            // Row 5: 4 Control Center style circular toggles (no reboot buttons)
            HStack(spacing: 14) {
                quickToggle(icon: "rectangle.portrait.rotate", title: model.displayAngle == 0 ? "屏幕旋转" : "竖屏 \(model.displayAngle)°", active: model.autoRotate, action: model.toggleAutoRotate)
                    .contextMenu {
                        Button("横屏 0°") { model.setDisplayAngle(0) }
                        Button("竖屏 90°") { model.setDisplayAngle(90) }
                        Button("倒置 180°") { model.setDisplayAngle(180) }
                        Button("竖屏 270°") { model.setDisplayAngle(270) }
                    }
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

final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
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
        popover.delegate = self
        popover.contentViewController = NSHostingController(rootView: DashboardView(model: model))

        model.onStatusBarUpdate = { [weak self] text in
            DispatchQueue.main.async {
                self?.statusItem.button?.title = text
            }
        }
        model.refresh(forceFull: true)
    }

    func popoverWillShow(_ notification: Notification) {
        model.isPopoverVisible = true
    }

    func popoverDidClose(_ notification: Notification) {
        model.isPopoverVisible = false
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
