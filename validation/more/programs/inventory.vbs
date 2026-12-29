' Lists all letters with their size. The object that reads the folder has a name of its own, like one of an
' installed program. cases.ps1 registers this name for the current user.
Option Explicit

Dim files, list, letter

On Error Resume Next
Set files = CreateObject("FaildiffTest.Files")
If Err.Number <> 0 Then
    WScript.StdErr.WriteLine "inventory.vbs: " & Err.Description
    WScript.Quit 1
End If
On Error GoTo 0

Set list = files.CreateTextFile("inventory.txt", True)
For Each letter In files.GetFolder("letters").Files
    list.WriteLine letter.Name & ";" & letter.Size
Next
list.Close
