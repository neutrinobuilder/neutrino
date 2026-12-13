package screens

import (
	"image/color"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"neutrino/androidapp/appstate"
)

// autoAskBlock is how long the answers of a question that opened by
// itself stay hidden: a touch already on its way never answers it.
const autoAskBlock = time.Second

// armAfterBlock hides objs (the answers or the close button of a question
// or notice that opens by itself) and returns content covered by a
// transparent veil that takes every touch: objs show, and the veil goes,
// after autoAskBlock without touches, each touch restarting it. Call it
// before the dialog is shown, and show the content it returns.
func armAfterBlock(content fyne.CanvasObject, objs ...fyne.CanvasObject) fyne.CanvasObject {
	for _, o := range objs {
		o.Hide()
	}
	v := &blockVeil{objs: objs}
	v.ExtendBaseWidget(v)
	v.restart()
	return container.NewStack(content, v)
}

// blockVeil covers a question while the touch block lasts (UI goroutine
// only).
type blockVeil struct {
	widget.BaseWidget
	objs []fyne.CanvasObject
	gen  int
}

// restart counts autoAskBlock again from now.
func (v *blockVeil) restart() {
	v.gen++
	gen := v.gen
	time.AfterFunc(autoAskBlock, func() {
		fyne.Do(func() {
			if gen != v.gen {
				return
			}
			v.Hide()
			for _, o := range v.objs {
				o.Show()
			}
		})
	})
}

// Tapped takes a touch during the block: it answers nothing and restarts
// the block.
func (v *blockVeil) Tapped(*fyne.PointEvent) { v.restart() }

func (v *blockVeil) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(canvas.NewRectangle(color.Transparent))
}

// autoAskDialog shows a question that opened by itself: body, then one
// button per option, shown after autoAskBlock; the dialog closes, then
// onPick runs with the option tapped.
func autoAskDialog(st *appstate.State, title string, body fyne.CanvasObject, options []string, onPick func(int)) *dialog.CustomDialog {
	var d *dialog.CustomDialog
	list := container.NewVBox(body)
	var buttons []fyne.CanvasObject
	for i, o := range options {
		b := hug(widget.NewButton(wb(st.Win, o), func() {
			d.Hide()
			onPick(i)
		}))
		buttons = append(buttons, b)
		list.Add(b)
	}
	d = dialog.NewCustomWithoutButtons(title, armAfterBlock(list, buttons...), st.Win)
	d.Show()
	return d
}
