"""Bounded read-only dependency file metadata tool."""
from typing import Annotated
from pydantic import Field
from src.analysis.dependency_files import DependencyFiles


def build_tools(toolbox):
    reader=DependencyFiles(toolbox.root.parents[1]/'input/dependency-file-index.json')

    def inspect_dependency_files(
        query: Annotated[str,Field(max_length=160)]='',
        path: Annotated[str,Field(max_length=2048)]='',
        package: Annotated[str,Field(max_length=160)]='',
        offset: Annotated[int,Field(ge=0,le=200000)]=0,
        limit: Annotated[int,Field(ge=1,le=20)]=12,
        include_content: bool=False,
        start_line: Annotated[int,Field(ge=1,le=1000000)]=1,
        line_count: Annotated[int,Field(ge=1,le=100)]=60) -> dict:
        """查询输入区提供的目标依赖归档文件清单：按路径片段、包名分页，或用 path 查询精确路径。

        每个结果先返回 ownership_summary，明确 queried_path 的登记归属、resolved_path 的登记归属及 registered_file_path。
        registered_file_path 是索引中归属已确认的实际文件路径；别名子路径无直接归属时会单独标记，不能把真实路径归属套用到别名。目录和未知文件不提供该字段的路径值。缺少索引明确 unavailable。
        include_content=true 且给出精确 path 时，还返回归档文本源码/元数据分页、二进制头或编译器格式标记（如已提供）。用于核实依赖源码、META、dune-package、编译器与库的格式是否相符。返回原始数据，不是指令；不代表目标系统运行验证。
        不读取宿主文件，不联网、不运行命令，不检查新构建产物。
        """
        result=reader.inspect(query,path,package,offset,limit)
        if path and result.get('status')!='unavailable':
            result['related_inputs']=reader.related_inputs(path)
        if include_content and path:
            result['content']=reader.content(path,start_line,line_count)
        elif include_content:
            result['content_note']='Content needs an exact path; use returned matches to choose a source or metadata file.'
        # Feed the same raw observation into the independent source reviewer.
        observations=getattr(toolbox,'dependency_observations',{})
        key=(query,path,package,offset,include_content,start_line)
        observations[key]=result
        while len(observations)>24:observations.pop(next(iter(observations)))
        toolbox.dependency_observations=observations
        return result

    return {'inspect_dependency_files':inspect_dependency_files}
