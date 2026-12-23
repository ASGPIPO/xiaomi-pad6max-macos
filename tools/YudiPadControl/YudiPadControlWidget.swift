import SwiftUI
import WidgetKit
import AppIntents

private let kYudiAutoRotateSuite = "com.yudi.padcontrol"
private let kYudiAutoRotateKey = "autoRotateEnabled"

struct ToggleGravityRotationIntent: SetValueIntent {
    static var title: LocalizedStringResource = "重力翻转"
    static var description = IntentDescription("开启或锁定小米平板 6 Max Pad 模式重力自动翻转")

    @Parameter(title: "重力自动翻转")
    var value: Bool

    func perform() async throws -> some IntentResult {
        let ud = UserDefaults(suiteName: kYudiAutoRotateSuite) ?? .standard
        ud.set(value, forKey: kYudiAutoRotateKey)
        ud.synchronize()
        let flagPath = (NSHomeDirectory() as NSString).appendingPathComponent(".yudi_auto_rotate")
        try? (value ? "1\n" : "0\n").write(toFile: flagPath, atomically: true, encoding: .utf8)
        DistributedNotificationCenter.default().post(
            name: Notification.Name("com.yudi.padcontrol.autoRotateChanged"),
            object: value ? "1" : "0"
        )
        return .result()
    }
}

struct GravityRotationControl: ControlWidget {
    static let kind: String = "com.yudi.padcontrol.gravity-rotation"

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: Self.kind) {
            let ud = UserDefaults(suiteName: kYudiAutoRotateSuite) ?? .standard
            let isOn = ud.bool(forKey: kYudiAutoRotateKey)
            ControlWidgetToggle(
                "重力翻转",
                isOn: isOn,
                action: ToggleGravityRotationIntent()
            ) { on in
                Label(
                    on ? "重力翻转" : "方向锁定",
                    systemImage: on ? "rectangle.landscape.rotate" : "lock.rotation"
                )
            }
        }
        .displayName("重力翻转")
        .description("一键开启或锁定 Pad 模式重力自动翻转")
    }
}

@main
struct YudiPadControlBundle: WidgetBundle {
    var body: some Widget {
        GravityRotationControl()
    }
}
