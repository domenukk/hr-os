~//~ HR-Code 6.0 Visual Form Definition (Form1.frm)
form Form1 {
  AppId: "hr_counter"
  Caption: "HR Counter"
  Subtitle: "Visual Form + HR Code-Behind"
  Category: "Utilities"
  BackColor: "#ece9d8"
  Width: 420
  Height: 310
  CanvasWidth: 344
  CanvasHeight: 204

  control label lblTitle {
    Id: "lbl-title"
    Caption: "Counter"
    Left: 20
    Top: 12
    Width: 304
    Height: 22
    BackColor: "#ece9d8"
    ForeColor: "#003c74"
    OnClick: "lblTitle_Click"
  }

  control counter txtCountDisplay {
    Id: "count-val"
    Caption: "0"
    Left: 20
    Top: 40
    Width: 304
    Height: 64
    BackColor: "#ffffff"
    ForeColor: "#0054e3"
    OnClick: "txtCountDisplay_Click"
  }

  control button CommandDec {
    Id: "btn-dec"
    Caption: "- Decrement"
    Left: 20
    Top: 116
    Width: 96
    Height: 30
    BackColor: "#f4f2e8"
    ForeColor: "#b91c1c"
    OnClick: "CommandDec_Click"
    Delta: -1
  }

  control button CommandReset {
    Id: "btn-rst"
    Caption: "Reset"
    Left: 124
    Top: 116
    Width: 96
    Height: 30
    BackColor: "#f4f2e8"
    ForeColor: "#0f172a"
    OnClick: "CommandReset_Click"
    Delta: 0
  }

  control button CommandInc {
    Id: "btn-inc"
    Caption: "+ Increment"
    Left: 228
    Top: 116
    Width: 96
    Height: 30
    BackColor: "#e3efff"
    ForeColor: "#003c74"
    OnClick: "CommandInc_Click"
    Delta: 1
  }

  control button CommandSaveVfs {
    Id: "btn-save-vfs"
    Caption: "Save State"
    Left: 20
    Top: 154
    Width: 148
    Height: 26
    BackColor: "#f4f2e8"
    ForeColor: "#0f172a"
    OnClick: "CommandSaveVfs_Click"
  }

  control button CommandNotify {
    Id: "btn-notify"
    Caption: "Send Notification"
    Left: 176
    Top: 154
    Width: 148
    Height: 26
    BackColor: "#f4f2e8"
    ForeColor: "#0f172a"
    OnClick: "CommandNotify_Click"
  }
}
