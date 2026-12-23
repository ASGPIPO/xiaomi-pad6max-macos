import SwiftUI
import AppKit

@main
struct YudiPadControlApp: App {
    var body: some Scene {
        Settings {
            VStack(spacing: 12) {
                Text("Yudi Pad 控制中心扩展")
                    .font(.headline)
                Text("打开右上角控制中心 → 点击底部「编辑控制」→ 搜索并添加「重力翻转」开关。")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
            }
            .padding(24)
            .frame(width: 340, height: 140)
        }
    }
}
