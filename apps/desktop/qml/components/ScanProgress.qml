import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: scanProgress
    property var progress: ({ mode: "indeterminate", label: "Ready" })
    property bool running: false
    readonly property bool isIndeterminate: !progress || progress.mode !== "determinate"

    Accessible.role: Accessible.ProgressBar
    Accessible.name: qsTr("Diagnostic scan progress")
    Accessible.description: scanProgress.progress ? (scanProgress.progress.label || "") : ""

    Label {
        text: scanProgress.progress ? (scanProgress.progress.label || "") : qsTr("Ready")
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
