// chart_widgets.go 图表组件逻辑：柱状图、饼图、折线图等数据可视化图表
// 数据组装与实时更新。
//
// 本文件属于 widgets 包，提供 UI 层复用的图表数据结构能力，
// 统一封装不同图表类型的数据契约，便于前端渲染层直接消费。
package widgets

// ChartType 表示图表类型枚举。
type ChartType int

const (
	// ChartBar 柱状图。
	ChartBar ChartType = iota
	// ChartPie 饼图。
	ChartPie
	// ChartLine 折线图。
	ChartLine
)

// ChartSeries 表示图表中的一条数据系列。
type ChartSeries struct {
	// Name 系列名称。
	Name string `json:"name"`
	// Values 数据点值列表，与 XAxis 一一对应。
	Values []float64 `json:"values"`
	// Color 系列颜色（CSS 颜色值），可选。
	Color string `json:"color,omitempty"`
}

// ChartData 表示图表的完整数据集合。
type ChartData struct {
	// XAxis X 轴标签列表。
	XAxis []string `json:"xAxis"`
	// Series 数据系列列表。
	Series []ChartSeries `json:"series"`
}

// ChartWidget 维护单个图表的状态与数据，支持设置全量数据、增量更新与渲染输出。
type ChartWidget struct {
	// chartType 图表类型。
	chartType ChartType
	// data 当前图表数据。
	data ChartData
	// dirty 数据是否已变更待重新渲染。
	dirty bool
}

// NewChartWidget 创建指定类型的 ChartWidget 实例。
func NewChartWidget(chartType ChartType) *ChartWidget {
	return &ChartWidget{
		chartType: chartType,
		data: ChartData{
			XAxis:  make([]string, 0),
			Series: make([]ChartSeries, 0),
		},
	}
}

// SetData 设置图表的全量数据，覆盖原有数据并标记为待渲染。
func (c *ChartWidget) SetData(data ChartData) {
	c.data = data
	c.dirty = true
}

// Update 增量更新或追加一条数据系列。
//
// 若存在同名系列则覆盖，否则追加。
func (c *ChartWidget) Update(series ChartSeries) {
	for i := range c.data.Series {
		if c.data.Series[i].Name == series.Name {
			c.data.Series[i] = series
			c.dirty = true
			return
		}
	}
	c.data.Series = append(c.data.Series, series)
	c.dirty = true
}

// Render 根据当前数据生成图表渲染产物。
//
// 骨架阶段返回 ChartData 本身，后续可对接具体图表库的序列化格式。
func (c *ChartWidget) Render() (interface{}, error) {
	c.dirty = false
	return c.data, nil
}
