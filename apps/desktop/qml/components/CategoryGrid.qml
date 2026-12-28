import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

GridLayout {
    id: grid
    property var categories: []
    property var selectedCategories: []
    columns: 3
    columnSpacing: 8
    rowSpacing: 8

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Diagnostic categories")
    Accessible.description: qsTr("Select categories to include in a scoped read-only scan")

    Repeater {
        model: grid.categories || []
        CheckBox {
            text: String(modelData)
            checked: true
            activeFocusOnTab: true
            Accessible.name: qsTr("Include category %1").arg(String(modelData))
        }
    }
}
