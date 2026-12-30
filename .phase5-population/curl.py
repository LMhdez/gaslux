import json, os, shutil, sys
args = sys.argv[1:]
url = args[-1]
with open(os.path.join(os.environ['LAB_ROOT'], 'routes.json')) as src:
    routes = json.load(src)
with open(os.path.join(os.environ['LAB_ROOT'], 'curl.log'), 'a') as out:
    print(url, file=out)
shutil.copyfile(routes[url], args[args.index('-o')+1])
