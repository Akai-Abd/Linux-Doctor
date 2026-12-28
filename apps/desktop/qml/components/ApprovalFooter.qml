import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Enforces separate confirmation step and exact typed phrase for High/Critical plans.
// Never offers bulk "fix all" for destructive actions.
Frame {
    id: footer
    property string requiredPhrase: ""
    property bool requiresSeparateStep: true
    property bool acknowledged: false
    property string typedPhrase: ""
    signal approvalSubmitted(bool acknowledged, string typedPhrase)

    readonly property bool phraseSatisfied: requiredPhrase === "" || typedPhrase.trim() === requiredPhrase
    readonly property bool canApprove: (!requiresSeparateStep || acknowledged) && phraseSatisfied

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Repair approval controls")
    Accessible.description: qsTr("Separate confirmation and exact typed phrase required for high or critical risk repairs")

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 8

        CheckBox {
            text: qsTr("I have reviewed the exact steps, risk, and backup limitations.")
            checked: footer.acknowledged
            activeFocusOnTab: true
            onToggled: footer.acknowledged = checked
            Accessible.name: qsTr("Acknowledge repair plan review")
        }

        Label {
            visible: footer.requiredPhrase !== ""
            text: qsTr("Type exactly to confirm: %1").arg(footer.requiredPhrase)
            font.bold: true
            wrapMode: Text.WordWrap
        }

        TextField {
            visible: footer.requiredPhrase !== ""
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
