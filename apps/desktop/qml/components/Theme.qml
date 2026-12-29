import QtQuick

// System-adaptive Light/Dark design tokens derived from the desktop SystemPalette.
// Instantiated once in AppShell.qml to avoid singleton/qmldir drift across Qt 6.4 and 6.10+.
QtObject {
    id: theme

    property SystemPalette sys: SystemPalette {
        colorGroup: SystemPalette.Active
    }

    readonly property real windowLuma: 0.2126 * sys.window.r + 0.7152 * sys.window.g + 0.0722 * sys.window.b
    readonly property bool isDark: windowLuma < 0.5

    // Surfaces
    readonly property color bgWindow: sys.window
    readonly property color bgContent: isDark ? "#0f172a" : "#f8fafc"
    readonly property color bgCard: isDark ? "#131c31" : "#ffffff"
    readonly property color bgSidebar: isDark ? "#0b1220" : "#f1f5f9"
    readonly property color bgSubtle: isDark ? "#18233c" : "#f1f5f9"
    readonly property color bgHover: isDark ? "#1e2c4a" : "#e2e8f0"

    // Borders
    readonly property color border: isDark ? "#26344d" : "#cbd5e1"
    readonly property color borderStrong: isDark ? "#3b4f73" : "#94a3b8"

    // Text
    readonly property color textPrimary: isDark ? "#f1f5f9" : "#0f172a"
    readonly property color textMuted: isDark ? "#94a3b8" : "#475569"

    // Brand accents (emerald / cyan / blue matching org.linuxdoctor.Desktop.svg)
    readonly property color accent: isDark ? "#34d399" : "#047857"
    readonly property color accentHover: isDark ? "#10b981" : "#065f46"
    readonly property color accentText: isDark ? "#052e1e" : "#ffffff"
    readonly property color accentSoft: isDark ? Qt.rgba(0.20, 0.83, 0.60, 0.14) : Qt.rgba(0.02, 0.59, 0.41, 0.10)
    readonly property color accentCyan: isDark ? "#22d3ee" : "#0891b2"
    readonly property color accentBlue: isDark ? "#60a5fa" : "#2563eb"

    // Semantic statuses (always paired with text + glyph, never color alone)
    readonly property color successBg: isDark ? Qt.rgba(0.20, 0.83, 0.60, 0.14) : "#ecfdf5"
    readonly property color successBorder: isDark ? "#34d399" : "#059669"
    readonly property color successText: isDark ? "#6ee7b7" : "#065f46"

    readonly property color warningBg: isDark ? Qt.rgba(0.98, 0.75, 0.14, 0.14) : "#fffbeb"
    readonly property color warningBorder: isDark ? "#f59e0b" : "#d97706"
    readonly property color warningText: isDark ? "#fcd34d" : "#92400e"

    readonly property color errorBg: isDark ? Qt.rgba(0.97, 0.44, 0.44, 0.15) : "#fef2f2"
    readonly property color errorBorder: isDark ? "#f87171" : "#dc2626"
    readonly property color errorText: isDark ? "#fca5a5" : "#991b1b"

    readonly property color infoBg: isDark ? Qt.rgba(0.13, 0.83, 0.93, 0.12) : "#ecfeff"
    readonly property color infoBorder: isDark ? "#22d3ee" : "#0891b2"
    readonly property color infoText: isDark ? "#67e8f9" : "#155e75"

    // Radii & spacing
    readonly property int radiusSm: 6
    readonly property int radiusMd: 8
    readonly property int radiusLg: 10
    readonly property int spaceSm: 8
    readonly property int spaceMd: 12
    readonly property int spaceLg: 16
}
