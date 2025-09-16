import json
import os

# root_dir = r'D:\Desktop\实验结果\GPT-4o-mini,每次生成5个补丁，迭代过程中使用top2x2的结果，选用前5个定位信息\results'
root_dir = r'./'
dict_1 = set()
listdir = os.listdir(
    root_dir
    )
repair_number = 0
repair_in_iteration = 0
fail_time = []
for project in listdir:
    if os.path.isfile(
            os.path.join(
                    root_dir,
                    project
                    )
            ):
        continue
    for vul_id in os.listdir(
            os.path.join(
                    root_dir,
                    project
                    )
            ):
        if not os.path.exists(
                os.path.join(
                        root_dir,
                        project,
                        vul_id,
                        'report.json'
                        )
                ):
            continue
        with open(
                os.path.join(
                        root_dir,
                        project,
                        vul_id,
                        'report.json'
                        ),
                'r'
                ) as f:
            bug = json.loads(
                f.read()
                )
            if 'validation' not in bug.keys():
                continue
            elif '"is-repair": true' in json.dumps(
                    bug['validation']
                    ):
                repair_number += 1
                # print(project, vul_id)
                # 将vul_id添加到dict_1中作为键，不需要添加值
                dict_1.add(
                    vul_id
                    )
                print(
                    'repair in first iteration',
                    project,
                    vul_id
                )
            else:
                fail_time.append(
                    bug['duration-minutes']
                    )
            if 'iterative_repair' not in bug.keys():
                continue
            elif '"is-repair": true' in json.dumps(
                    bug['iterative_repair']
                    ):
                repair_in_iteration += 1
                repair_number += 1
                print(
                    'repair in iteration',
                    project,
                    vul_id
                    )
            else:
                fail_time.append(
                    bug['duration-minutes']
                    )
print(
    "repair_number:{}".format(
        repair_number
        )
    )
print(
    "repair_in_iteration:{}".format(
        repair_in_iteration
        )
    )
# 将dict_1转为字典

print(
    dict_1
    )
print(
    "fail_time:{}".format(
        fail_time
        )
    )
