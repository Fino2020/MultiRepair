# encoding: utf-8
# @File  : generate_diff_file.py
# @Author: Yzl
# @Desc : 
# @Date  :  2025/02/14
import json
import os

root_dir = './results'
for project in os.listdir(root_dir):
	if os.path.isfile(os.path.join(root_dir, project)):
		continue
	for vul_id in os.listdir(os.path.join(root_dir, project)):
		if not os.path.exists(os.path.join(root_dir, project, vul_id, 'report.json')):
			continue
		with open(os.path.join(root_dir, project, vul_id, 'report.json'), 'r', encoding='utf-8') as f:
			report = json.loads(f.read())
			if '"is-repair": true,' in json.dumps(report):
				print('yes')
				if 'validation' in report and '"is-repair": true,' in json.dumps(report['validation']):
					for candidate in report['validation']['evaluations']:
						if candidate['is-repair']:
							# 将candidate['candidate-diff']字段写入文件diff.patch,并将candidate['location']字段写入diff.patch的第一行
							with open(os.path.join(root_dir, project, vul_id, candidate['location'].split('/')[-1].replace('.c', '').replace(':', '_')+'.txt'), 'w', encoding='utf-8') as f:
								f.write(candidate['candidate-diff'])
								print('write to file:', os.path.join(root_dir, project, vul_id, candidate['location'].split('/')[-1].replace('.c', '').replace(':', '_')+'.txt'))
				if 'iterative_repair' in report and '"is-repair": true,' in json.dumps(report['iterative_repair']):
					for iteration in report['iterative_repair']['iterative'].keys():
						print(iteration)
						try:
							for evaluation in report['iterative_repair']['iterative'][iteration]:
								for candidate in evaluation['evaluations']:
									if candidate['is-repair']:
										with open(os.path.join(root_dir, project, vul_id, candidate['location'].split('/')[-1].replace('.c', '').replace(':', '_')+'.txt'), 'w', encoding='utf-8') as f:
											f.write(candidate['candidate-diff'])
											print('write to file:', os.path.join(root_dir, project, vul_id, candidate['location'].split('/')[-1].replace('.c', '').replace(':', '_')+'.txt'))
						except Exception as e:
							print(e)
							print(project, '', vul_id)