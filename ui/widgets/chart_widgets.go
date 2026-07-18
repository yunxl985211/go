// Package widgets 提供图表组件的后端数据组装与实时更新能力。
package widgets

// ChartType 表示图表类型枚举。
type ChartType string

const (
	// ChartBar 柱状图。
	ChartBar ChartType = "bar"
	// ChartPie 饼图。
	ChartPie ChartType = "pie"
	// ChartLine 折线图（趋势）。
	ChartLine ChartType = "line"
)

// ChartSeries 描述一条数据系列。
type ChartSeries struct {
	// Name 系列名称。
	Name string
	// Data 数据点（按 x 轴顺序）。
	Data []float64
}

// ChartData 描述图表渲染所需的完整数据结构。
type ChartData struct {
	// Type 图表类型。
	Type ChartType
	// Categories x 轴分类（柱状/折线）或扇区标签（饼图）。
	Categories []string
	// Series 数据系列列表（饼图通常仅一条）。
	Series []ChartSeries
}

// ChartWidget 提供柱状图、饼图、折线图的数据组装与实时更新能力。
// 后端按场景聚合数据并组装为 ChartData，前端可直接喂给 ECharts 等图表库。
type ChartWidget struct {
	// data 当前图表数据快照。
	data ChartData
	// subscribers 实时更新订阅者通道（用于增量推送）。
	subscribers []chan ChartData
}

// NewChartWidget 构造图表组件实例。
func NewChartWidget(t ChartType) *ChartWidget {
	return &ChartWidget{data: ChartData{Type: t}}
}

// SetData 全量替换图表数据。
func (c *ChartWidget) SetData(data ChartData) {
	// TODO: 替换快照并广播给订阅者
	c.data = data
}

// UpdateSeries 增量更新指定系列（用于实时趋势）。
func (c *ChartWidget) UpdateSeries(seriesName string, point float64) {
	// TODO: 追加数据点并维护滑动窗口大小
	// TODO: 广播增量更新到所有订阅者
}

// Subscribe 注册一个实时更新订阅通道，返回取消订阅函数。
func (c *ChartWidget) Subscribe() (<-chan ChartData, func()) {
	// TODO: 创建 buffered channel 并加入 subscribers
	ch := make(chan ChartData, 16)
	c.subscribers = append(c.subscribers, ch)
	return ch, func() {
		// TODO: 从 subscribers 移除并关闭 channel
	}
}

// Snapshot 返回当前图表数据快照。
func (c *ChartWidget) Snapshot() ChartData {
	return c.data
}

