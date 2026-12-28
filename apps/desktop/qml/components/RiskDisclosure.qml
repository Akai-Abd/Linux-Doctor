import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: disclosure
    property var risk: ({ label: "Informational", icon: "info-circle" })
    property string backupNotice: ""
    property string availabilityNotice: ""

    Accessible.role: Accessible.AlertMessage
    Accessible.name: qsTr("Risk disclosure")
    Accessible.description: disclosure.backupNotice

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 6
        RiskBadge {
            labelText: disclosure.risk ? disclosure.risk.label : qsTr("Informational")
            iconToken: disclosure.risk ? disclosure.risk.icon : "info-circle"
        }
        Label { text: disclosure.backupNotice; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: disclosure.availabilityNotice; wrapMode: Text.WordWrap; Layout.fillWidth: true }
    }
}
