package main

import "slices"

// 凭据只对应最近一次单目标变更。完整条目保留在服务端，不能用客户端的
// 标签认领管理模块的规则，或者把更新暂停、泄漏防护恢复成手动项。
type connBlockChange struct {
	version undoVersion
	item    connBlock
	index   int
	removed bool
}

func (s *server) undoConnBlock(it connBlock, add bool, token string, fields int) actionResp {
	if token == "" || fields != 4 {
		return filterRejected("bad params", "撤销封锁仅需 mac、kind、value 和 undo_token")
	}
	return s.editConnBlocks(func(f *connBlockFile) actionResp {
		c := s.connUndo
		if add != c.removed || !c.item.sameTarget(it) || !c.version.matches(connBlocksPath(s.hncDir), token) {
			return undoConflict()
		}
		if add {
			if c.index > len(f.Items) || len(f.Items) >= connBlockMaxItems || slices.ContainsFunc(f.Items, it.sameTarget) {
				return undoConflict()
			}
			f.Items = slices.Insert(f.Items, c.index, c.item)
		} else {
			if c.index >= len(f.Items) || f.Items[c.index] != c.item {
				return undoConflict()
			}
			f.Items = slices.Delete(f.Items, c.index, c.index+1)
		}
		return actionResp{OK: true}
	})
}
