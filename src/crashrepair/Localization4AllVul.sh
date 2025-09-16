#!/bin/bash

declare -A dict_project_vul_id

dict_project_vul_id[libjpeg]="CVE-2018-19664  CVE-2018-14498  CVE-2017-15232  CVE-2012-2806"
dict_project_vul_id[potrace]="CVE-2013-7437"
dict_project_vul_id[libxml2]="CVE-2017-5969  REDTEAM-CVE-2022-40303  CVE-2016-1839  REDTEAM-CVE-2021-3516  CVE-2016-1838  CVE-2012-5134  REDTEAM-CVE-2016-1833"
dict_project_vul_id[binutils]="CVE-2017-15025  CVE-2017-14745  CVE-2017-6965  CVE-2017-15020  REDTEAM-CVE-2021-43149  REDTEAM-CVE-2021-20294"
dict_project_vul_id[libming]="CVE-2018-8964  CVE-2018-8806  CVE-2016-9264"
dict_project_vul_id[jasper]="REDTEAM-CVE-2021-3272  CVE-2016-9557  REDTEAM-CVE-2020-27828  CVE-2016-8691"
dict_project_vul_id[coreutils]="gnubug-26545  gnubug-25003  gnubug-25023  gnubug-19784"
dict_project_vul_id[zziplib]="CVE-2017-5976  CVE-2017-5975  CVE-2017-5974"
dict_project_vul_id[libtiff]="'bugzilla-2611  CVE-2016-9273  CVE-2016-9532  REDTEAM-CVE-2022-4645  REDTEAM-CVE-2022-48281  CVE-2016-3186  CVE-2017-7599  CVE-2016-5314  CVE-2016-10272  REDTEAM-CVE-2016-10268  REDTEAM-CVE-2018-18557  CVE-2016-5321  REDTEAM-CVE-2017-17095  CVE-2016-10094  CVE-2016-10092  CVE-2017-7600  CVE-2017-7601  bugzilla-2633  CVE-2017-5225  CVE-2017-7595'"
dict_project_vul_id[libarchive]="CVE-2016-5844"



for project in "${!dict_project_vul_id[@]}"; do
    for vul_id in ${dict_project_vul_id[$project]}; do
        # Construct the correct path
        project_path="/data/vulnloc/$project/$vul_id/bug.json"

        crashrepair analyze $project_path
    done
done

#for project in "${!dict_project_vul_id[@]}"; do
#    for vul_id in ${dict_project_vul_id[$project]}; do
#        echo "Processing $project - $vul_id"
#
#        # Construct the correct path
#        project_path="/home/yuntong/vulnfix/data/$project/$vul_id"
#
#        # Check if the directory exists
#        if [ ! -d "$project_path" ]; then
#            echo "Directory does not exist: $project_path"
#            continue
#        fi
#
#        # Change to the project directory
#        cd "$project_path"
#
#        # Check if setup.sh exists and is executable
#        if [ -x "./setup.sh" ]; then
#            ./setup.sh
#        else
#            echo "setup.sh not found or not executable in $project_path"
#        fi
#
#        # Run vulnfix to repair
#        cd /home/yuntong/vulnfix
#        vulnfix_config="data/$project/$vul_id/config"
#
#        # Check if the config file exists
#        if [ -f "$vulnfix_config" ]; then
#            vulnfix "$vulnfix_config"
#        else
#            echo "Config file not found: $vulnfix_config"
#        fi
#
#        echo "Finished processing $project - $vul_id"
#        echo "----------------------------------------"
#    done
#done
