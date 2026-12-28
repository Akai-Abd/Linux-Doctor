import QtQuick
import QtQuick.Controls

TextField {
    id: searchField
    placeholderText: qsTr("Search findings and modules...")
    activeFocusOnTab: true
    signal queryChanged(string query)

    onTextChanged: searchField.queryChanged(text)
    Keys.onEscapePressed: text = ""

    Accessible.role: Accessible.EditableText
    Accessible.name: qsTr("Global search")
    Accessible.description: qsTr("Filter diagnostic findings, modules, and history")
}
