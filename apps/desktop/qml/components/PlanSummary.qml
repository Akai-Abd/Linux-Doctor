import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: summary
    property var plan: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair plan summary")
    Accessible.description: qsTr("Displays playbook title, version, description, and reboot requirement")

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 6
        Label { text: summary.plan.title || qsTr("No repair plan selected"); font.bold: true; font.pixelSize: 18 }
        Label { text: summary.plan.description || qsTr("Select a compatible playbook from Finding detail to inspect steps."); wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: summary.plan.requires_reboot ? qsTr("Reboot required after verification.") : qsTr("Reboot not expected.") }
    }
}
