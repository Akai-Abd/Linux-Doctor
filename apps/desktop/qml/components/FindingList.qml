import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: listRoot
    property var findings: []
    signal findingClicked(string findingId)

    spacing: 8
    Accessible.role: Accessible.List
    Accessible.name: qsTr("Diagnostic findings")
    Accessible.description: qsTr("Findings with severity icon, confidence, honesty status, and summary")

    Label {
        visible: !listRoot.findings || listRoot.findings.length === 0
        text: qsTr("No findings recorded yet. Run a diagnostic scan to collect evidence.")
    }

    Repeater {
        model: listRoot.findings || []

        Frame {
            Layout.fillWidth: true
            activeFocusOnTab: true
            Keys.onReturnPressed: listRoot.findingClicked(modelData.id)

            RowLayout {
                anchors.fill: parent
                spacing: 12

                RiskBadge {
                    labelText: modelData.severity_label || qsTr("Info")
                    iconToken: modelData.severity_icon || "info-circle"
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    Label { text: modelData.title || ""; font.bold: true; wrapMode: Text.WordWrap; Layout.fillWidth: true }
                    Label {
                        text: qsTr("%1 • Confidence: %2 • %3").arg(modelData.status_label || qsTr("Unknown")).arg(modelData.confidence_label || qsTr("Low")).arg(modelData.summary || "")
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                }

                Button {
                    text: qsTr("Inspect")
                    activeFocusOnTab: true
                    onClicked: listRoot.findingClicked(modelData.id)
                    Accessible.name: qsTr("Inspect finding %1").arg(modelData.title || "")
                }
            }
        }
    }
}
