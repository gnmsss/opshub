package backup

import (
	"context"
	"errors"
	"fmt"
	"strings"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

// redisRestoreScript performs an atomic, fail-safe online Redis RDB restore for
// either Docker container mode (OPSHUB_REDIS_MODE=container) or native systemd
// host mode (OPSHUB_REDIS_MODE=host).
//
// Flow:
//  1. Decompress and verify the 5-byte RDB magic header ("REDIS") BEFORE stopping Redis.
//  2. Query Redis CONFIG GET dir / dbfilename / appendonly.
//  3. Handle AOF conflict (disable / move aside appendonlydir & appendonly.aof*).
//  4. Stop Redis (docker stop or systemctl stop).
//  5. Atomically stage & replace dump.rdb preserving ownership/permissions.
//  6. Start Redis and verify PING == PONG and DBSIZE health check.
const redisRestoreScript = `set -eu
umask 077

stage_rdb=$(mktemp /tmp/opshub-redis-rdb.XXXXXXXX)
trap 'rm -f -- "$stage_rdb"' 0
trap 'exit 1' HUP INT TERM

case "$OPSHUB_FILE" in
  *.gz) gunzip -c -- "$OPSHUB_FILE" > "$stage_rdb" ;;
  *)    cp -- "$OPSHUB_FILE" "$stage_rdb" ;;
esac

if [ ! -s "$stage_rdb" ]; then
  echo "解压后的 RDB 文件为空" >&2
  exit 1
fi

magic=$(dd if="$stage_rdb" bs=5 count=1 2>/dev/null || true)
if [ "$magic" != "REDIS" ]; then
  echo "无效的 RDB 归档文件头（缺少 REDIS 标识）" >&2
  exit 1
fi

redis_cmd() {
  if [ "$OPSHUB_REDIS_MODE" = "container" ]; then
    if [ -n "${REDISCLI_AUTH:-}" ]; then
      docker exec -i -e REDISCLI_AUTH "$OPSHUB_CONTAINER" redis-cli "$@"
    else
      docker exec -i "$OPSHUB_CONTAINER" redis-cli "$@"
    fi
  else
    redis-cli -h "$OPSHUB_DBHOST" -p "$OPSHUB_DBPORT" "$@"
  fi
}

cfg_val() {
  redis_cmd --raw CONFIG GET "$1" 2>/dev/null | sed -n '2p' | tr -d '\r' || true
}

rdb_dir=$(cfg_val dir)
rdb_file=$(cfg_val dbfilename)
aof_state=$(cfg_val appendonly)

if [ -z "$rdb_dir" ]; then
  if [ "$OPSHUB_REDIS_MODE" = "container" ]; then
    rdb_dir="/data"
  else
    rdb_dir="/var/lib/redis"
  fi
fi
if [ -z "$rdb_file" ]; then
  rdb_file="dump.rdb"
fi
case "$rdb_file" in
  */*|..|.) echo "非法的 Redis dbfilename: $rdb_file" >&2; exit 1 ;;
esac

ts=$(date +%s)

if [ "$OPSHUB_REDIS_MODE" = "container" ]; then
  if [ "$aof_state" = "yes" ]; then
    redis_cmd CONFIG SET appendonly no >/dev/null 2>&1 || true
  fi

  host_dir=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "'"$rdb_dir"'"}}{{.Source}}{{end}}{{end}}' "$OPSHUB_CONTAINER" 2>/dev/null || true)

  docker stop "$OPSHUB_CONTAINER" >/dev/null

  if [ -n "$host_dir" ] && [ -d "$host_dir" ]; then
    target_path="${host_dir%/}/${rdb_file}"
    owner=$(stat -c '%u:%g' -- "$target_path" 2>/dev/null || stat -c '%u:%g' -- "$host_dir" 2>/dev/null || echo "")
    perms=$(stat -c '%a' -- "$target_path" 2>/dev/null || echo "640")
    if [ -e "${host_dir%/}/appendonlydir" ]; then
      mv -f -- "${host_dir%/}/appendonlydir" "${host_dir%/}/appendonlydir.opshub.bak.${ts}"
    fi
    for aof in "${host_dir%/}"/appendonly.aof*; do
      if [ -e "$aof" ]; then
        mv -f -- "$aof" "${aof}.opshub.bak.${ts}"
      fi
    done
    if [ -f "$target_path" ]; then
      cp -p -- "$target_path" "${target_path}.opshub.bak.${ts}" 2>/dev/null || true
    fi
    tmp_target="${host_dir%/}/.${rdb_file}.opshub-stage.${ts}"
    cp -- "$stage_rdb" "$tmp_target"
    if [ -n "$owner" ]; then
      chown "$owner" -- "$tmp_target" 2>/dev/null || true
    fi
    chmod "$perms" -- "$tmp_target" 2>/dev/null || true
    mv -f -- "$tmp_target" "$target_path"
  else
    docker cp "$stage_rdb" "${OPSHUB_CONTAINER}:${rdb_dir%/}/${rdb_file}"
  fi

  docker start "$OPSHUB_CONTAINER" >/dev/null
else
  svc=""
  for cand in redis-server redis valkey-server valkey; do
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$cand" 2>/dev/null; then
      svc="$cand"
      break
    fi
  done

  if [ "$aof_state" = "yes" ]; then
    redis_cmd CONFIG SET appendonly no >/dev/null 2>&1 || true
  fi

  if [ -n "$svc" ]; then
    systemctl stop "$svc"
  else
    redis_cmd SHUTDOWN NOSAVE >/dev/null 2>&1 || true
    sleep 1
  fi

  target_path="${rdb_dir%/}/${rdb_file}"
  if [ ! -d "$rdb_dir" ]; then
    echo "Redis 数据目录不存在: $rdb_dir" >&2
    exit 1
  fi
  owner=$(stat -c '%u:%g' -- "$target_path" 2>/dev/null || stat -c '%u:%g' -- "$rdb_dir" 2>/dev/null || echo "")
  perms=$(stat -c '%a' -- "$target_path" 2>/dev/null || echo "640")
  if [ -e "${rdb_dir%/}/appendonlydir" ]; then
    mv -f -- "${rdb_dir%/}/appendonlydir" "${rdb_dir%/}/appendonlydir.opshub.bak.${ts}"
  fi
  for aof in "${rdb_dir%/}"/appendonly.aof*; do
    if [ -e "$aof" ]; then
      mv -f -- "$aof" "${aof}.opshub.bak.${ts}"
    fi
  done
  if [ -f "$target_path" ]; then
    cp -p -- "$target_path" "${target_path}.opshub.bak.${ts}" 2>/dev/null || true
  fi
  tmp_target="${rdb_dir%/}/.${rdb_file}.opshub-stage.${ts}"
  cp -- "$stage_rdb" "$tmp_target"
  if [ -n "$owner" ]; then
    chown "$owner" -- "$tmp_target" 2>/dev/null || true
  fi
  chmod "$perms" -- "$tmp_target" 2>/dev/null || true
  mv -f -- "$tmp_target" "$target_path"

  if [ -n "$svc" ]; then
    systemctl start "$svc"
  else
    echo "未检测到受管的 Redis systemd 服务，请手动启动 Redis" >&2
    exit 1
  fi
fi

# Health check: wait up to 30s for PING == PONG, then verify DBSIZE.
healthy=0
i=0
while [ "$i" -lt 30 ]; do
  pong=$(redis_cmd --raw PING 2>/dev/null | tr -d '\r' || true)
  if [ "$pong" = "PONG" ]; then
    healthy=1
    break
  fi
  sleep 1
  i=$((i + 1))
done

if [ "$healthy" != "1" ]; then
  echo "Redis 重启后健康检查失败（PING 未返回 PONG）" >&2
  exit 1
fi

dbsize=$(redis_cmd --raw DBSIZE 2>/dev/null | tr -d '\r' || true)
if [ -z "$dbsize" ]; then
  echo "Redis 重启后 DBSIZE 校验失败" >&2
  exit 1
fi
printf 'redis_restore_ok dbsize=%s\n' "$dbsize"
`

// restoreRedis verifies the backup artifact's SHA-256 digest (fail-closed) and
// performs an atomic online RDB restore on either Docker container or native host Redis.
func (m *Manager) restoreRedis(
	ctx context.Context,
	record store.BackupRecord,
	control func(string) (agentv1.AgentControlServiceClient, error),
	targetFn func(*store.Storage) (Target, error),
) error {
	if record.Status != "success" || record.Kind != "redis" {
		return errors.New("无效的 Redis 备份记录")
	}
	inst, err := m.store.GetDBInstance(ctx, record.Source.InstanceID)
	if err != nil {
		return errors.New("Redis 实例不存在")
	}
	if inst.Type != "redis" || inst.ServerID != record.ServerID {
		return errors.New("Redis 实例与备份记录不匹配")
	}
	if err := database.ValidateInstance(inst); err != nil {
		return fmt.Errorf("Redis 实例配置无效：%w", err)
	}
	pw, err := m.box.Decrypt(inst.Password)
	if err != nil {
		return err
	}
	st, err := m.store.GetStorage(ctx, record.StorageID)
	if err != nil {
		return errors.New("备份存储不存在")
	}
	t, err := targetFn(st)
	if err != nil {
		return err
	}
	ctrl, err := control(record.ServerID)
	if err != nil {
		return err
	}

	file, cleanup, err := t.Fetch(ctx, ctrl, record.Location)
	if err != nil {
		return err
	}
	defer cleanup()

	// Fail closed if recorded SHA-256 does not match the fetched artifact bytes.
	if err := verifyRemoteFileSHA256(ctx, ctrl, file, record.EffectiveSHA256()); err != nil {
		return err
	}

	c := database.Client{Inst: inst, Password: pw, Ctrl: ctrl}
	env := append(c.ShellEnv(),
		"OPSHUB_FILE="+file,
		"OPSHUB_REDIS_MODE="+strings.TrimSpace(inst.Mode),
	)
	return runScript(ctx, ctrl, redisRestoreScript, env)
}
