import QtQuick
import QtQuick.Controls

TextField {
    id: searchField
    placeholderText: qsTr("Search offline knowledge and findings...")
    placeholderTextColor: Qt.rgba(palette.text.r, palette.text.g, palette.text.b, 0.6)
    activeFocusOnTab: true
    signal queryChanged(string query)

    onTextChanged: searchField.queryChanged(text)
    Keys.onEscapePressed: text = ""

    Accessible.role: Accessible.EditableText
    Accessible.name: qsTr("Global search")
    Accessible.description: qsTr("Search offline knowledge articles, recovery guides, diagnostic findings, and cached articles")
}
