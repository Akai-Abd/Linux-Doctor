import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Unified async lifecycle display: Idle, Loading (indeterminate when unknown), Success, Failure, Cancelled.
Frame {
    id: banner
    property string status: "idle"
    property var progress: ({ mode: "indeterminate", label: "" })
    property string message: ""

    readonly property bool isIndeterminate: !progress || progress.mode !== "determinate"

    Accessible.role: Accessible.AlertMessage
    Accessible.name: qsTr("Action status: %1").arg(banner.status)
    Accessible.description: banner.message || (banner.progress ? banner.progress.label : "")

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 6

        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            BusyIndicator {
                running: banner.status === "loading" && banner.isIndeterminate
                visible: running
                Accessible.name: qsTr("Working")
            }

            Label {
                text: banner.message || (banner.progress ? banner.progress.label : "")
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }

        ProgressBar {
            Layout.fillWidth: true
            visible: banner.status === "loading"
            indeterminate: banner.isIndeterminate
            from: 0
            to: 100
            value: banner.isIndeterminate ? 0 : (banner.progress.percent || 0)

            Accessible.role: Accessible.ProgressBar
            Accessible.name: banner.isIndeterminate ? qsTr("Indeterminate progress") : qsTr("Progress %1 percent").arg(value)
        }
    }
}
