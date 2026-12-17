货物到期记录管理系统
华邦市场（民都鲁）有限公司 / HUA BAN MARKETING (BTU) SDN BHD

两个分页：
1. 查看日期与记录：日历按记录日期显示数量，查看当天登记货物；搜索、状态筛选、编辑、删除、标记已处理、导出当前列表 CSV。
2. 记录到期货物：记录日期、货物名称、货物到期日期、数量；可选编号、单位、存放位置、备注。

部署：
1. 使用已有 Supabase 项目，在 SQL Editor 执行 supabase-expiry.sql（新资料表，不会改变原送货资料）。
2. 运行 SQL 添加员工授权邮箱：
   insert into public.expiry_members(email) values (lower('staff@example.com')) on conflict do nothing;
3. 在 Authentication > Users 邀请/创建相同的邮箱账号。确保 Email 登录及邮箱确认启用。
4. 在 Authentication > URL Configuration 添加实际 GitHub Pages 网站 URL（包括结尾 /）为允许的 Redirect URL。使用该网址进行登录和密码重设。
5. 发布 index.html；前端只使用原有的 Supabase publishable key，不使用 service_role 密钥。
6. 员工使用自己的邮箱和密码登录；没有名单权限的账号不能读取或修改库存。
7. 移除员工：delete from public.expiry_members where email = lower('staff@example.com');

状态依据马来西亚日历日期计算，今天到期计入“30 天内到期”，昨天及更早到期的未处理货物计入“已过期”，已处理从前两种统计排除。
所有保存、修改和删除均等待云端响应，不以本地缓存冒充保存成功。
旧 delivery_data 仍保留，旧网页可从 GitHub 历史版本恢复。
