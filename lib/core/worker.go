package core

import (
	"context"
	"time"
)

// workerContext 是单个任务执行单元的上下文，实现 ResultEmitter 接口。
// 它把模块产生的结果/日志/进度桥接到 ResultStore 与 EventSink（WebSocket）。
type workerContext struct {
	task  *Task
	mod   Module
	store *ResultStore
	sink  EventSink
}

// Emit 推送一条结果：写入内存存储 + 通过 sink 实时推送给前端。
func (w *workerContext) Emit(r *Result) {
	if r == nil {
		return
	}
	if r.TaskID == "" {
		r.TaskID = w.task.ID
	}
	if r.Module == "" {
		r.Module = w.mod.Name()
	}
	if r.FoundAt.IsZero() {
		r.FoundAt = time.Now()
	}
	// 去重写入；只有新结果才推送
	if w.store.Add(r) {
		if w.sink != nil {
			w.sink.OnResult(r)
		}
	}
}

// Log 推送一条实时日志。
func (w *workerContext) Log(level LogLevel, msg string) {
	entry := &LogEntry{
		TaskID:  w.task.ID,
		Level:   level,
		Message: msg,
		Time:    time.Now(),
	}
	if w.sink != nil {
		w.sink.OnLog(entry)
	}
}

// Progress 更新任务进度并推送。
func (w *workerContext) Progress(done, total int) {
	if total > 0 {
		w.task.SetTotal(total)
	}
	// done 表示已完成数；这里采用绝对值设置更稳健
	w.task.setDone(int64(done))
	d, t, p := w.task.Progress()
	if w.sink != nil {
		w.sink.OnProgress(&ProgressUpdate{
			TaskID:  w.task.ID,
			Done:    d,
			Total:   t,
			Percent: p,
			State:   StateRunning,
		})
	}
}

// runWorker 执行具体扫描任务：处理请求、调用检测模块、返回结果。
// 每个 worker 是一个独立的 Go 协程，由调度器统一分配任务。
func runWorker(parent context.Context, task *Task, mod Module, store *ResultStore, sink EventSink) {
	defer func() {
		if rcv := recover(); rcv != nil {
			task.SetState(StateFailed)
			task.mu.Lock()
			task.Error = toString(rcv)
			task.mu.Unlock()
			if sink != nil {
				sink.OnTaskState(task.ID, StateFailed, task.Error)
			}
		}
	}()

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	task.bindContext(ctx)
	task.SetState(StateRunning)
	if sink != nil {
		sink.OnTaskState(task.ID, StateRunning, "")
	}

	wctx := &workerContext{task: task, mod: mod, store: store, sink: sink}
	err := mod.Execute(ctx, task, wctx)

	finalState := StateCompleted
	errMsg := ""
	if err != nil {
		if ctx.Err() == context.Canceled && task.State == StateTerminated {
			finalState = StateTerminated
		} else if ctx.Err() == context.Canceled && task.State == StatePaused {
			finalState = StatePaused
		} else {
			finalState = StateFailed
			errMsg = err.Error()
		}
	}
	task.SetState(finalState)
	task.mu.Lock()
	task.Error = errMsg
	task.mu.Unlock()
	if sink != nil {
		sink.OnTaskState(task.ID, finalState, errMsg)
	}
}

// toString 把任意 recover 值转为字符串。
func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case error:
		return x.Error()
	default:
		return ""
	}
}
