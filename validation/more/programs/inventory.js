// Lists all letters with their size. The object that reads the folder has a name of its own, like one of an
// installed program. cases.ps1 registers this name for the current user.
var files;
try {
    files = new ActiveXObject("FaildiffTest.Files");
} catch (error) {
    WScript.StdErr.WriteLine("inventory.js: " + error.message);
    WScript.Quit(1);
}
var list = files.CreateTextFile("inventory.txt", true);
for (var letters = new Enumerator(files.GetFolder("letters").Files); !letters.atEnd(); letters.moveNext()) {
    list.WriteLine(letters.item().Name + ";" + letters.item().Size);
}
list.Close();
