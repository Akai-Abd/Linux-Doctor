import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: disclosure
    property var risk: ({ label: "Unavailable", icon: "info-circle" })
    property string backupNotice: ""
    property string availabilityNotice: ""

    Accessible.role: Accessible.AlertMessage
    Accessible.name: qsTr("Risk disclosure")
    Accessible.description: disclosure.backupNotice

    contentItem: ColumnLayout {
        spacing: 6
        RiskBadge {
            labelText: disclosure.risk ? disclosure.risk.label : qsTr("Unavailable")
            iconToken: disclosure.risk ? disclosure.risk.icon : "info-circle"
        }
        Label {
            visible: disclosure.backupNotice !== ""
            text: disclosure.backupNotice
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
        Label {
            visible: disclosure.availabilityNotice !== ""
            text: disclosure.availabilityNotice
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
    }
}
