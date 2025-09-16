import os

dict_2 = {
	'potrace':    ['CVE-2013-7437'],
	'libtiff':    ['CVE-2016-9532',
	               'REDTEAM-CVE-2022-4645',
	               'REDTEAM-CVE-2022-48281',
	               'CVE-2016-3186', 'CVE-2017-7599',
	               'CVE-2016-5314',
	               'CVE-2016-10272',
	               'REDTEAM-CVE-2016-10268',
	               'REDTEAM-CVE-2018-18557',
	               'CVE-2016-5321', 'CVE-2016-10094',
	               'CVE-2016-10092', 'CVE-2017-7600',
	               'CVE-2017-7601',
	               'bugzilla-2633', 'CVE-2017-5225'],
	'coreutils':  ['gnubug-25023', 'gnubug-19784'],
	'libarchive': ['CVE-2016-5844'],
	'libxml2':    ['CVE-2017-5969', 'CVE-2016-1839',
	               'REDTEAM-CVE-2021-3516',
	               'CVE-2016-1838',
	               'CVE-2012-5134',
	               'REDTEAM-CVE-2016-1833'],
	'libjpeg':    ['CVE-2018-19664',
	               'CVE-2018-14498',
	               'CVE-2017-15232',
	               'CVE-2012-2806'],
	'jasper':     ['CVE-2016-9557', 'REDTEAM-CVE-2020-27828', 'CVE-2016-8691'],
	'libming':    ['CVE-2018-8964', 'CVE-2018-8806', 'CVE-2016-9264'],
	'zziplib':    ['CVE-2017-5976', 'CVE-2017-5975', 'CVE-2017-5974'],
	'binutils':   ['CVE-2017-15025', 'CVE-2017-14745',
	               'CVE-2017-6965',
	               'CVE-2017-15020'],
}
number = 0
for i in dict_2.keys():
	number += len(dict_2[i])
print(number)
