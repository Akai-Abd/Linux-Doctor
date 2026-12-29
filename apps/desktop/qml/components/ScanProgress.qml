import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: scanProgress
    property var theme: null
    property var progress: ({ mode: "indeterminate", label: "Ready" })
    property bool running: false
    readonly property bool isIndeterminate: !progress || progress.mode !== "determinate"

    Accessible.role: Accessible.ProgressBar
    Accessible.name: qsTr("Diagnostic scan progress")
    Accessible.description: scanProgress.progress ? (scanProgress.progress.label || "") : ""

    Frame {
        Layout.fillWidth: true
        padding: 12
        background: Rectangle {
            color: scanProgress.theme ? scanProgress.theme.bgCard : palette.base
            border.color: scanProgress.running && scanProgress.theme
                ? scanProgress.theme.accentCyan
                : (scanProgress.theme ? scanProgress.theme.border : palette.mid)
            border.width: 1
            radius: scanProgress.theme ? scanProgress.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 8

            Label {
                text: scanProgress.progress ? (scanProgress.progress.label || "") : qsTr("Ready")
                font.pixelSize: 13
                color: scanProgress.theme ? scanProgress.theme.textPrimary : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }

            ProgressBar {
                Layout.fillWidth: true
                indeterminate: scanProgress.isIndeterminate
                from: 0
                to: 100
                value: scanProgress.isIndeterminate ? 0 : (scanProgress.progress.percent || 0)
                visible: scanProgress.running
            }
        }
    }
}
