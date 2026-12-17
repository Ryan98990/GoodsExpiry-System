# 员工管理 / Staff management

## 初次配置（管理员一次完成）

1. 在现有 Supabase 项目的 SQL Editor 运行 `supabase-staff-upgrade.sql`。这会为原有员工保留现有权限，并增加员工管理所需的数据结构和数据库限制。不要另外运行旧的仅查看升级脚本。
2. 在 Authentication > Users 确认用于管理系统的本人邮箱和 User ID。只有确定该账号是你自己的管理员账号，才在 SQL Editor 执行以下语句（把占位符换成确认后的 User ID）：

```sql
insert into public.expiry_staff_admins(user_id)
select u.id from auth.users u
join public.expiry_members m on lower(u.email)=m.email
where u.id = 'YOUR-CONFIRMED-AUTH-UUID'::uuid
and u.email_confirmed_at is not null and m.enabled
on conflict do nothing;
```

3. 在 Supabase 左侧 Edge Functions > Deploy a new function > Via Editor 创建一个名为 `expiry-staff-create` 的函数，将 `supabase/functions/expiry-staff-create/index.ts` 的完整代码复制进去并部署。函数自身验证用户登录 JWT 和数据库里的管理员身份；不需要在网页设置任何 service-role 密钥。若平台旧版 JWT 验证不兼容新的签名密钥，可在该函数设置关闭 legacy JWT 检查，因为代码仍会逐次验证用户身份及管理员权限。
4. 完成数据库和函数配置后部署新版网站，再用管理员账号登录。右侧会有「员工管理」。

## 日常操作

- 添加员工：输入邮箱；可创建登录账号（设置至少 8 位的初始密码），或者关联一个已经存在且邮箱已确认的登录账号。
- 点击员工旁边「编辑」，勾选所需权限；不勾选任何操作权限时仅可查看货物和照片。
- 新员工默认仅查看。取消「启用账号」会停用该员工对本系统的访问；不会删除登录账号或旧货物。
- 允许新增货物同时允许在编辑时新增到期批次；仅有编辑权限可以修改已有批次。
- 允许标记已处理是独立权限，不能借此改货物日期、数量等资料。
- 管理员账号不允许在网页中降权或停用。员工修改权限后，数据库立即限制写入；刷新网站显示新的按钮。
- 导出权限控制网站导出按钮，无法阻止复制、截屏或获取本来有权查看的信息。
- 所有界面支持中文、英语、马来语。不要共享管理员密码或 service-role 密钥。
