import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: options
    property var remediationIds: []
    property string availabilityNote: ""
    signal reviewRequested(string playbookId)
    spacing: 6

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair options")
    Accessible.description: qsTr("Compatible playbooks require plan review before execution")

    Label { text: options.availabilityNote; wrapMode: Text.WordWrap; Layout.fillWidth: true }

    Label {
        visible: !options.remediationIds || options.remediationIds.length === 0
        text: qsTr("No automated repair playbooks are available for this finding.")
    }

    Repeater {
        model: options.remediationIds || []
        RowLayout {
            Layout.fillWidth: true
            Label { text: String(modelData); Layout.fillWidth: true }
            Button {
                text: qsTr("Review repair plan")
                activeFocusOnTab: true
                onClicked: options.reviewRequested(String(modelData))
                Accessible.name: qsTr("Review repair plan %1").arg(String(modelData))
            }
        }
    }
}
