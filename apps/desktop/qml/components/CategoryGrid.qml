import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

GridLayout {
    id: grid
    property var theme: null
    property var categories: []
    property var selectedCategories: []
    signal categoryToggled(string category, bool enabled)
    columns: 3
    columnSpacing: 12
    rowSpacing: 8

    function isCategorySelected(category) {
        return grid.selectedCategories.indexOf(String(category)) >= 0
    }

    function displayLabelForCategory(category) {
        switch (String(category)) {
        case "system": return qsTr("System")
        case "cpu_memory": return qsTr("CPU & Memory")
        case "gpu_display": return qsTr("GPU & Display")
        case "audio": return qsTr("Audio")
        case "storage": return qsTr("Storage")
        case "network": return qsTr("Network")
        case "services": return qsTr("Services")
        case "packages": return qsTr("Packages")
        case "boot_kernel": return qsTr("Boot & Kernel")
        default: return String(category)
        }
    }

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Diagnostic categories")
    Accessible.description: qsTr("Select categories to include in a scoped read-only scan")

    Repeater {
        model: grid.categories || []
        CheckBox {
            required property var modelData
            text: grid.displayLabelForCategory(modelData)
            checked: grid.isCategorySelected(modelData)
            activeFocusOnTab: true
            onToggled: grid.categoryToggled(String(modelData), checked)
            Accessible.name: qsTr("Include category %1").arg(grid.displayLabelForCategory(modelData))
        }
    }
}
