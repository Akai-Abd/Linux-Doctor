import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: disclosure
    property var theme: null
    property var risk: ({ label: "Unavailable", icon: "info-circle" })
    property string backupNotice: ""
    property string availabilityNotice: ""
    padding: 14

    readonly property bool isHighRisk: Boolean(disclosure.risk && (disclosure.risk.icon === "danger-stop" || disclosure.risk.icon === "alert-octagon"))
    readonly property bool isMedRisk: Boolean(disclosure.risk && disclosure.risk.icon === "warning-triangle")

    background: Rectangle {
        color: disclosure.theme ? disclosure.theme.bgCard : palette.base
        border.color: disclosure.theme
            ? (disclosure.isHighRisk ? disclosure.theme.errorBorder : (disclosure.isMedRisk ? disclosure.theme.warningBorder : disclosure.theme.border))
            : palette.mid
        border.width: disclosure.isHighRisk || disclosure.isMedRisk ? 2 : 1
        radius: disclosure.theme ? disclosure.theme.radiusMd : 8
    }

    Accessible.role: Accessible.AlertMessage
    Accessible.name: qsTr("Risk disclosure")
    Accessible.description: disclosure.backupNotice

    contentItem: ColumnLayout {
        spacing: 8
        RiskBadge {
            theme: disclosure.theme
            labelText: disclosure.risk ? disclosure.risk.label : qsTr("Unavailable")
            iconToken: disclosure.risk ? disclosure.risk.icon : "info-circle"
        }
        Label {
            visible: disclosure.backupNotice !== ""
            text: disclosure.backupNotice
            font.pixelSize: 12
            color: disclosure.theme ? disclosure.theme.textPrimary : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
        Label {
            visible: disclosure.availabilityNotice !== ""
            text: disclosure.availabilityNotice
            font.pixelSize: 12
            color: disclosure.theme ? disclosure.theme.textMuted : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
    }
}
