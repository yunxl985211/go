package utils

import (
	"strings"
	"sync"
)

// DictManager 字典管理工具，加载并缓存各类爆破字典
type DictManager struct {
	mu      sync.RWMutex
	users   []string
	passes  []string
	combos  map[string][]string // 自定义字典
}

// NewDictManager 创建字典管理器
func NewDictManager() *DictManager {
	return &DictManager{
		users:  defaultUsers(),
		passes: defaultPasswords(),
		combos: make(map[string][]string),
	}
}

// LoadUsers 加载用户名字典
// 优先从嵌入文件系统加载，失败则使用内置默认字典
func (d *DictManager) LoadUsers(path string) {
	if path == "" {
		path = "data/default_dicts/users.txt"
	}
	if lines, err := ReadEmbedLines(path); err == nil && len(lines) > 0 {
		d.mu.Lock()
		d.users = lines
		d.mu.Unlock()
	}
}

// LoadPasswords 加载密码字典
func (d *DictManager) LoadPasswords(path string) {
	if path == "" {
		path = "data/default_dicts/passwords.txt"
	}
	if lines, err := ReadEmbedLines(path); err == nil && len(lines) > 0 {
		d.mu.Lock()
		d.passes = lines
		d.mu.Unlock()
	}
}

// Users 返回用户名列表
func (d *DictManager) Users() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.users))
	copy(out, d.users)
	return out
}

// Passwords 返回密码列表
func (d *DictManager) Passwords() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]string, len(d.passes))
	copy(out, d.passes)
	return out
}

// SetCustom 设置自定义字典
func (d *DictManager) SetCustom(name string, items []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.combos[name] = items
}

// GetCustom 获取自定义字典
func (d *DictManager) GetCustom(name string) []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out, ok := d.combos[name]
	if !ok {
		return nil
	}
	cp := make([]string, len(out))
	copy(cp, out)
	return cp
}

// ComboPairs 返回用户名/密码组合迭代器（惰性生成）
// limit <= 0 表示全部
func (d *DictManager) ComboPairs(limit int) []UserPass {
	users := d.Users()
	passes := d.Passwords()
	var out []UserPass
	for _, u := range users {
		for _, p := range passes {
			out = append(out, UserPass{User: u, Pass: p})
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// UserPass 用户名/密码组合
type UserPass struct {
	User string
	Pass string
}

// defaultUsers 内置默认用户名
func defaultUsers() []string {
	return strings.Split(`root
admin
administrator
guest
test
user
oracle
mysql
postgres
sa
ftp
www
nginx
apache
tomcat
redis
mongo
elastic
ubuntu
centos
debian
git
jenkins
gitlab
nagios
zabbix
backup
operator
superadmin
sysadmin
support`, "\n")
}

// defaultPasswords 内置默认密码
func defaultPasswords() []string {
	return strings.Split(`123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
admin
root
letmein
welcome
monkey
password1
abc123
123321
654321
superman
qazwsx
michael
football
shadow
master
11111111
00000000
1234567890
admin123
root123
toor
P@ssw0rd
Passw0rd
Admin@123
Root@123
qwerty123
welcome123
changeme`, "\n")
}
