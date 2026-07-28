"""插件加载器 - 自动发现和加载插件"""
import os
import importlib.util
import inspect


class PluginLoader:
    def __init__(self, plugin_dir: str):
        self.plugin_dir = plugin_dir

    def load_all(self):
        """扫描 plugins/ 目录，加载所有插件"""
        plugins = []
        if not os.path.exists(self.plugin_dir):
            return plugins

        for fname in sorted(os.listdir(self.plugin_dir)):
            if fname.startswith("_") or fname == "base.py":
                continue
            if not fname.endswith(".py"):
                continue

            module_path = os.path.join(self.plugin_dir, fname)
            loaded = self._load_plugin(module_path)
            if loaded:
                if isinstance(loaded, list):
                    plugins.extend(loaded)
                else:
                    plugins.append(loaded)

        return plugins

    def _load_plugin(self, path: str):
        """加载单个插件文件"""
        try:
            module_name = os.path.splitext(os.path.basename(path))[0]
            spec = importlib.util.spec_from_file_location(module_name, path)
            if not spec or not spec.loader:
                return None

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            # 查找 BasePlugin 子类（支持一个文件多个插件）
            from plugins.base import BasePlugin
            loaded = []
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(obj, BasePlugin) and obj is not BasePlugin:
                    try:
                        loaded.append(obj())
                    except Exception:
                        pass
            return loaded if loaded else None
        except Exception as e:
            print(f"  [!] 加载插件失败 {os.path.basename(path)}: {e}")
            return None
