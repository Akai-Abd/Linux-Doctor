import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Unified async lifecycle display: Idle, Loading (indeterminate when unknown), Success, Failure, Cancelled.
Frame {
    id: banner
    property var theme: null
    property string status: "idle"
    property var progress: ({ mode: "indeterminate", label: "" })
    property string message: ""

    readonly property bool isIndeterminate: !progress || progress.mode !== "determinate"
    padding: 12

    background: Rectangle {
        radius: banner.theme ? banner.theme.radiusMd : 8
        color: {
            if (!banner.theme) return palette.alternateBase
            if (banner.status === "success") return banner.theme.successBg
            if (banner.status === "failure") return banner.theme.errorBg
            if (banner.status === "cancelled") return banner.theme.warningBg
            if (banner.status === "loading") return banner.theme.infoBg
            return banner.theme.bgCard
        }
        border.color: {
            if (!banner.theme) return palette.mid
            if (banner.status === "success") return banner.theme.successBorder
            if (banner.status === "failure") return banner.theme.errorBorder
            if (banner.status === "cancelled") return banner.theme.warningBorder
            if (banner.status === "loading") return banner.theme.infoBorder
            return banner.theme.border
        }
        border.width: 1
    }

    Accessible.role: Accessible.AlertMessage
    Accessible.name: qsTr("Action status: %1").arg(banner.status)
    Accessible.description: banner.message || (banner.progress ? banner.progress.label : "")

    contentItem: ColumnLayout {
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
                font.pixelSize: 13
                color: {
                    if (!banner.theme) return palette.windowText
                    if (banner.status === "success") return banner.theme.successText
                    if (banner.status === "failure") return banner.theme.errorText
                    if (banner.status === "cancelled") return banner.theme.warningText
                    if (banner.status === "loading") return banner.theme.infoText
                    return banner.theme.textPrimary
                }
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
