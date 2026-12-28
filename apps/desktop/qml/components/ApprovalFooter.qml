import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Enforces separate confirmation step and exact typed phrase for High/Critical plans.
// Fails closed if requiresTypedConfirmation is true and requiredPhrase is empty.
// Resets state whenever planId or requiredPhrase changes. Never offers bulk "fix all".
Frame {
    id: footer
    property string planId: ""
    property bool requiresTypedConfirmation: false
    property string requiredPhrase: ""
    property bool requiresSeparateStep: true
    property bool canExecute: false
    property bool acknowledged: false
    property string typedPhrase: ""
    signal approvalSubmitted(bool acknowledged, string typedPhrase)

    readonly property bool needsPhrase: requiresTypedConfirmation || requiredPhrase !== ""
    readonly property bool phraseSatisfied: !needsPhrase || (requiredPhrase !== "" && typedPhrase.trim() === requiredPhrase)
    readonly property bool canApprove: canExecute && (!requiresSeparateStep || acknowledged) && phraseSatisfied

    function resetConfirmation() {
        acknowledged = false
        typedPhrase = ""
        if (ackCheckBox) {
            ackCheckBox.checked = Qt.binding(function() { return footer.acknowledged })
        }
        if (phraseField) {
            phraseField.text = Qt.binding(function() { return footer.typedPhrase })
        }
    }

    onPlanIdChanged: resetConfirmation()
    onRequiredPhraseChanged: resetConfirmation()

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Repair approval controls")
    Accessible.description: qsTr("Separate confirmation and exact typed phrase required for high or critical risk repairs")

    contentItem: ColumnLayout {
        spacing: 8

        CheckBox {
            id: ackCheckBox
            text: qsTr("I have reviewed the exact steps, risk, and backup limitations.")
            checked: footer.acknowledged
            enabled: footer.canExecute
            activeFocusOnTab: true
            onCheckedChanged: footer.acknowledged = checked
            Accessible.name: qsTr("Acknowledge repair plan review")
        }

        Label {
            visible: footer.requiresTypedConfirmation && footer.requiredPhrase === ""
            text: qsTr("Approval blocked: required confirmation phrase is unavailable for this high/critical plan.")
            font.bold: true
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }

        Label {
            visible: footer.requiredPhrase !== ""
            text: qsTr("Type exactly to confirm: %1").arg(footer.requiredPhrase)
            font.bold: true
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }

        TextField {
            id: phraseField
            visible: footer.needsPhrase
            enabled: footer.canExecute && footer.requiredPhrase !== ""
            text: footer.typedPhrase
            placeholderText: footer.requiredPhrase
            activeFocusOnTab: true
            Layout.fillWidth: true
            onTextChanged: footer.typedPhrase = text
            Accessible.role: Accessible.EditableText
            Accessible.name: qsTr("Typed confirmation phrase")
            Accessible.description: qsTr("Must exactly match the displayed confirmation phrase")
        }

        Button {
            text: qsTr("Submit plan for authorization")
            enabled: footer.canApprove
            activeFocusOnTab: true
            onClicked: footer.approvalSubmitted(footer.acknowledged, footer.typedPhrase)
            Accessible.name: qsTr("Submit repair plan for authorization")
        }
    }
}
