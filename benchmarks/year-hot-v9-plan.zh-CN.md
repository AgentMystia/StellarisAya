# 两个受控年度的 v9 主线程样本

在 Linux x86-64 的 27144646 构建、全 DLC、无模组环境中，复用 st17sqA 与 st20s2A 的原版输入和已归档的原版主线程数据。原来名称相近的两个 C 进程均运行 v17。本次只新增 v9 的 eqAnnualR2307 与 eqAnnualR2311 各一次，按年份先后独立运行。仅作诊断，不排名速度，不追加样本。

保持 AI 开、任务池关、空选、原始种子、单线程和自然加载。两份采样窗口分别为 150 秒和 280 秒，主线程采样器标称周期为 503,000 纳秒。先核对输入、程序、采样器、启动参数、首末状态和记录数量。按 profile.json 的半开区间过滤 whole.tsv。原版采样器实际启动略晚于请求起点，单列差值。标出丢弃、采样不足、年终任务不一致和年度轨迹分歧，不补齐或混用不同进程的结果。

分母为窗口内全部主线程样本。按映像内实际指令地址分开统计原函数、重写点、转出的辅助代码、原地保留部分和外部库。只在映射明确时合并同一类任务的代码区域，避免把移到辅助段的样本算作消失。优先检查两个年度都频繁停留的区域。另列静态直接调用点数量与这些地址上的样本。采样器没有每次调用的流水记录，不能据此还原实际调用次数，也不能把停留变化当作节约时间。

从父目录执行，两个通配路径在实测前分别确认只有一个同日期原档。启动器只复制指定测试档到隔离目录。

~~~bash
out=build/static-recompile
save='home/.local/share/Paradox Interactive/Stellaris/save games'
./.local-dev/dev bench serialprofile eqAnnualR2307 "$out/candidates/v9/stellaris" \
  --test-save "$out/live/st17sqA/$save"/*/2307.03.17.sav -threads=1 --profile-seconds=150
./.local-dev/dev bench serialprofile eqAnnualR2311 "$out/candidates/v9/stellaris" \
  --test-save "$out/live/st20s2A/$save"/*/2311.01.01.sav -threads=1 --profile-seconds=280
~~~
