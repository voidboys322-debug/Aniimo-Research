#!/usr/bin/env python3
import argparse,csv,json,collections,hashlib,re,statistics,os
from pathlib import Path

MAX_OUTPUT=100_000_000
CHANNEL_NAMES=["Position","Normal","Tangent","Color","TexCoord0","TexCoord1","TexCoord2","TexCoord3","TexCoord4","TexCoord5","TexCoord6","TexCoord7","BlendWeight","BlendIndices"]
FORMAT_NAMES={0:"Float",1:"Float16",2:"UNorm8",3:"SNorm8",4:"UNorm16",5:"SNorm16",6:"UInt8",7:"SInt8",8:"UInt16",9:"SInt16",10:"UInt32",11:"SInt32"}
FORMAT_BYTES={0:4,1:2,2:1,3:1,4:2,5:2,6:1,7:1,8:2,9:2,10:4,11:4}
RELEVANT=re.compile(r"alpha|cutoff|density|grass|veget|sway|wind|fade|distance|instance|transparen|cull|foliage|ground",re.I)

def read_csv(p):
    with Path(p).open("r",encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def write_csv(p,fields,rows):
    with Path(p).open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader();w.writerows(rows)
def safe(v):
    if isinstance(v,bytes):return {"bytes":len(v),"sha256":hashlib.sha256(v).hexdigest()}
    if isinstance(v,dict):return {str(k):safe(x) for k,x in v.items()}
    if isinstance(v,(list,tuple)):return [safe(x) for x in v]
    if isinstance(v,(str,int,float,bool)) or v is None:return v
    return repr(v)[:240]
def sf_name(ob):return str(getattr(getattr(ob,"assets_file",None),"name",""))
def all_objs(env):
    x=getattr(env,"objects",[])
    return list(x.values()) if isinstance(x,dict) else list(x)
def key_index(objects):
    idx=collections.defaultdict(list)
    for ob in objects:
        try:idx[(sf_name(ob),int(ob.path_id))].append(ob)
        except Exception:pass
    return idx
def locate(root,name,cache):
    if name in cache:return cache[name]
    hits=list(Path(root).rglob(Path(name).name))
    cache[name]=hits[0] if hits else None
    return cache[name]
def stream_dict(tree):
    v=tree.get("m_StreamData",{}) if isinstance(tree,dict) else {}
    return v if isinstance(v,dict) else {}
def read_resource(path,ob,offset,size):
    if not path or not size:return b""
    from UnityPy.helpers.ResourceReader import get_resource_data
    return bytes(get_resource_data(path,ob.assets_file,int(offset or 0),int(size)))
def band_stats(img):
    results={}
    bands=img.getbands()
    for band in bands:
        hist=img.getchannel(band).histogram()
        total=sum(hist)
        if not total:continue
        def pct(n):return round(100.0*n/total,4)
        results[band]={"min":next((i for i,x in enumerate(hist) if x),None),
                       "max":next((i for i in range(len(hist)-1,-1,-1) if hist[i]),None),
                       "zero_pct":pct(hist[0]) if len(hist)>0 else 0,
                       "below_64_pct":pct(sum(hist[:64])),"below_128_pct":pct(sum(hist[:128])),
                       "above_192_pct":pct(sum(hist[193:])),"above_250_pct":pct(sum(hist[251:]))}
    return bands,results
def mesh_channel_info(channels):
    out=[]
    for c in channels:
        idx=int(c.get("channel_index") or 0)
        fmt=int(c.get("format") or 0);dim=int(c.get("dimension") or 0)
        offset=int(c.get("offset") or 0);stream=int(c.get("stream") or 0)
        if dim<=0:continue
        out.append({"channel_index":idx,"attribute":CHANNEL_NAMES[idx] if idx<len(CHANNEL_NAMES) else "Unknown",
                    "stream":stream,"offset":offset,"format":fmt,"format_name":FORMAT_NAMES.get(fmt,"Unknown"),
                    "dimension":dim,"component_bytes":FORMAT_BYTES.get(fmt),"field_bytes":(FORMAT_BYTES.get(fmt,0)*dim)})
    return out
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--search-root",required=True)
    ap.add_argument("--mesh-csv",required=True)
    ap.add_argument("--channel-csv",required=True)
    ap.add_argument("--resolved-csv",required=True)
    ap.add_argument("--material-csv",required=True)
    ap.add_argument("--out",required=True)
    a=ap.parse_args()
    import UnityPy
    version=str(getattr(UnityPy,"__version__",""))
    if version!="1.25.4":raise SystemExit("UNITYPY_VERSION_MISMATCH="+version)
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    mesh_rows=read_csv(a.mesh_csv);channel_rows=read_csv(a.channel_csv)
    resolved_rows=read_csv(a.resolved_csv);material_rows=read_csv(a.material_csv)
    mesh_rows=[r for r in mesh_rows if r.get("path_id")]
    tex_rows=[r for r in resolved_rows if r.get("target_class")=="Texture2D" and r.get("resolution_status")=="RESOLVED"]
    shader_rows=[r for r in resolved_rows if r.get("target_class")=="Shader" and r.get("resolution_status")=="RESOLVED"]
    print("MODE=READ_ONLY_STREAMED_GRASS_MESH_AND_TEXTURE_ANALYSIS_V12",flush=True)
    print("MESH_ROWS={} CHANNEL_ROWS={} TEXTURE_OBJECT_ROWS={} SHADER_ROWS={} MATERIAL_ROWS={}".format(
        len(mesh_rows),len(channel_rows),len(tex_rows),len(shader_rows),len(material_rows)),flush=True)
    errors=[];mesh_streams=[];mesh_channels=[];texture_stats=[];texture_channels=[];shader_props=[];material_values=[];lod_groups=collections.defaultdict(list)
    cache={};mesh_grouped=collections.defaultdict(list)
    for r in mesh_rows:mesh_grouped[r.get("bundle","")].append(r)
    for bi,(bundle,rows) in enumerate(sorted(mesh_grouped.items()),1):
        p=locate(a.search_root,bundle,cache)
        if not p:
            errors.append({"stage":"MESH_BUNDLE_LOOKUP","bundle":bundle,"detail":"NOT_FOUND"});continue
        print("MESH_BUNDLE={}/{} {}".format(bi,len(mesh_grouped),p.name),flush=True)
        try:env=UnityPy.load(str(p));idx=key_index(all_objs(env))
        except Exception as e:
            errors.append({"stage":"MESH_BUNDLE_LOAD","bundle":p.name,"detail":repr(e)});continue
        for r in rows:
            key=(r.get("assets_file",""),int(r["path_id"]))
            found=idx.get(key,[])
            if not found:
                errors.append({"stage":"MESH_OBJECT","bundle":p.name,"detail":"NOT_FOUND {} {}".format(*key)});continue
            ob=found[0]
            try:
                tree=ob.read_typetree()
                if not isinstance(tree,dict):tree={}
                sd=stream_dict(tree);path=str(sd.get("path","") or "")
                offset=int(sd.get("offset") or 0);size=int(sd.get("size") or 0)
                vd=tree.get("m_VertexData",{}) if isinstance(tree,dict) else {}
                if not isinstance(vd,dict):vd={}
                inline=vd.get("m_DataSize",b"")
                inline_bytes=bytes(inline) if isinstance(inline,(bytes,bytearray,memoryview)) else b""
                raw=b"";status="NO_STREAM_DATA"
                if path and size:
                    try:
                        raw=read_resource(path,ob,offset,size)
                        status="RESOURCE_RESOLVED" if len(raw)==size else "RESOURCE_SIZE_MISMATCH"
                    except Exception as e:
                        status="RESOURCE_READ_ERROR";errors.append({"stage":"MESH_RESOURCE","bundle":p.name,"detail":"{} {}".format(r.get("object_name"),repr(e))})
                elif inline_bytes:
                    raw=inline_bytes;status="INLINE_VERTEX_BYTES"
                ch=[x for x in channel_rows if x.get("path_id")==r.get("path_id") and x.get("asset_path")==r.get("asset_path")]
                layout=mesh_channel_info(ch)
                streams=collections.defaultdict(list)
                for x in layout:streams[x["stream"]].append(x)
                stride_info=[]
                for stream,items in streams.items():
                    stride=max(x["offset"]+x["field_bytes"] for x in items)
                    stride_info.append({"stream":stream,"stride_bytes":stride,"attributes":[x["attribute"] for x in items]})
                vc=int(vd.get("m_VertexCount") or 0)
                expected=sum(x["stride_bytes"]*vc for x in stride_info) if stride_info else 0
                record={"asset_path":r.get("asset_path",""),"bundle":p.name,"assets_file":key[0],"path_id":key[1],
                        "object_name":str(r.get("object_name") or tree.get("m_Name","")),"vertex_count":vc,
                        "stream_path":path,"stream_filename":Path(path.replace("\\","/")).name if path else "",
                        "stream_offset":offset,"stream_size_declared":size,"stream_bytes_read":len(raw),
                        "stream_sha256":hashlib.sha256(raw).hexdigest() if raw else "",
                        "stream_head_hex":raw[:48].hex(),"inline_vertex_bytes":len(inline_bytes),
                        "channel_count_used":len(layout),"channel_layout_json":json.dumps(layout,separators=(",",":")),
                        "stride_by_stream_json":json.dumps(stride_info,separators=(",",":")),
                        "vertex_bytes_expected_from_layout":expected,"stream_matches_layout_size":bool(raw and expected==len(raw)),
                        "index_buffer_bytes":int(r.get("index_buffer_payload_bytes") or 0),
                        "index_format":tree.get("m_IndexFormat"),"mesh_vertex_compressed":tree.get("m_VertexCompressed"),
                        "local_bounds_json":json.dumps(safe(tree.get("m_LocalAABB",{})),separators=(",",":")),
                        "resource_status":status}
                mesh_streams.append(record)
                for x in layout:
                    mesh_channels.append(dict({"asset_path":r.get("asset_path",""),"bundle":p.name,"path_id":key[1],"mesh_name":record["object_name"]},**x))
                name=record["object_name"];m=re.search(r"_LOD(\d+)",name)
                family=name[:m.start()] if m else name
                lod_groups[family].append(record)
            except Exception as e:errors.append({"stage":"MESH_TYPETREE","bundle":p.name,"detail":repr(e)})
    # Resolve and inspect streamed textures.
    tex_unique={}
    for r in tex_rows:
        k=(r.get("target_cab",""),r.get("path_id",""),r.get("candidate_file",""))
        tex_unique.setdefault(k,r)
    tex_grouped=collections.defaultdict(list)
    for r in tex_unique.values():tex_grouped[r.get("candidate_file","")].append(r)
    for bi,(file,rows) in enumerate(sorted(tex_grouped.items()),1):
        if not file or not Path(file).is_file():
            errors.append({"stage":"TEXTURE_BUNDLE_LOOKUP","bundle":file,"detail":"CANDIDATE_FILE_MISSING"});continue
        print("TEXTURE_BUNDLE={}/{} {}".format(bi,len(tex_grouped),Path(file).name),flush=True)
        try:env=UnityPy.load(file);idx=key_index(all_objs(env))
        except Exception as e:
            errors.append({"stage":"TEXTURE_BUNDLE_LOAD","bundle":Path(file).name,"detail":repr(e)});continue
        for r in rows:
            try:
                key=(r.get("assets_file",""),int(r["path_id"]));found=idx.get(key,[])
                if not found:
                    errors.append({"stage":"TEXTURE_OBJECT","bundle":Path(file).name,"detail":"NOT_FOUND {} {}".format(*key)});continue
                ob=found[0];tree=ob.read_typetree()
                if not isinstance(tree,dict):tree={}
                sd=stream_dict(tree);path=str(sd.get("path","") or "")
                offset=int(sd.get("offset") or 0);size=int(sd.get("size") or 0)
                raw=b"";resource_status="NO_STREAM_DATA"
                if path and size:
                    try:
                        raw=read_resource(path,ob,offset,size)
                        resource_status="RESOURCE_RESOLVED" if len(raw)==size else "RESOURCE_SIZE_MISMATCH"
                    except Exception as e:
                        resource_status="RESOURCE_READ_ERROR"
                        errors.append({"stage":"TEXTURE_RESOURCE","bundle":Path(file).name,"detail":r.get("target_object_name","")+" "+repr(e)})
                image_mode="";image_size="";image_bands=[];channel_data={};decode_status="NOT_ATTEMPTED"
                try:
                    data=ob.parse_as_object()
                    image=data.image
                    image_mode=image.mode;image_size="{}x{}".format(*image.size)
                    image_bands,channel_data=band_stats(image);decode_status="DECODED"
                except Exception as e:
                    decode_status="DECODE_ERROR";errors.append({"stage":"TEXTURE_DECODE","bundle":Path(file).name,"detail":r.get("target_object_name","")+" "+repr(e)})
                texture_stats.append({"texture_name":r.get("target_object_name",""),"material_property":r.get("property_name",""),
                    "cab":r.get("target_cab",""),"path_id":r.get("path_id",""),"bundle":Path(file).name,
                    "width":tree.get("m_Width"),"height":tree.get("m_Height"),"texture_format":tree.get("m_TextureFormat"),
                    "mip_count":tree.get("m_MipCount"),"complete_image_size":tree.get("m_CompleteImageSize"),
                    "stream_path":path,"stream_offset":offset,"stream_size_declared":size,
                    "stream_bytes_read":len(raw),"stream_sha256":hashlib.sha256(raw).hexdigest() if raw else "",
                    "image_mode":image_mode,"image_size":image_size,"image_bands_json":json.dumps(image_bands),
                    "channel_stats_json":json.dumps(channel_data,separators=(",",":")),
                    "resource_status":resource_status,"decode_status":decode_status})
                for band,stat in channel_data.items():
                    texture_channels.append({"texture_name":r.get("target_object_name",""),"material_property":r.get("property_name",""),"band":band,**stat})
            except Exception as e:errors.append({"stage":"TEXTURE_ANALYSIS","bundle":Path(file).name,"detail":repr(e)})
    # Shader property metadata comes from the resolved Shader typetrees.
    for r in shader_rows:
        try:
            selected=json.loads(r.get("target_selected_values_json") or "[]")
            shader_name=next((x.get("value") for x in selected if x.get("field_path")=="$.m_ParsedForm.m_Name"),"")
            prop_objs=[x.get("value") for x in selected if x.get("field_path")=="$.m_ParsedForm.m_PropInfo"]
            for pi in prop_objs:
                for prop in (pi.get("m_Props",[]) if isinstance(pi,dict) else []):
                    nm=str(prop.get("m_Name",""));desc=str(prop.get("m_Description",""))
                    shader_props.append({"shader_name":shader_name,"shader_cab":r.get("target_cab",""),
                        "property_name":nm,"description":desc[:1000],"type":prop.get("m_Type"),
                        "flags":prop.get("m_Flags"),
                        "default_values_json":json.dumps([prop.get("m_DefValue[0]"),prop.get("m_DefValue[1]"),prop.get("m_DefValue[2]"),prop.get("m_DefValue[3]")],separators=(",",":")),
                        "default_texture_json":json.dumps(safe(prop.get("m_DefTexture",{})),separators=(",",":")),
                        "relevant":bool(RELEVANT.search(nm+" "+desc))})
        except Exception as e:errors.append({"stage":"SHADER_METADATA","bundle":r.get("candidate_file",""),"detail":repr(e)})
    # Material float values: compare only already-resolved shader/material fields; no edits.
    for m in material_rows:
        for field in ("saved_floats_json","saved_colors_json"):
            try:vals=json.loads(m.get(field) or "[]")
            except Exception:vals=[]
            for item in vals if isinstance(vals,list) else []:
                if isinstance(item,(list,tuple)) and len(item)>=2:nm,val=str(item[0]),item[1]
                elif isinstance(item,dict):nm,val=str(item.get("first","")),item.get("second")
                else:continue
                if RELEVANT.search(nm):
                    material_values.append({"asset_path":m.get("asset_path",""),"material_bundle":m.get("bundle",""),
                        "material_path_id":m.get("path_id",""),"field":field,"property_name":nm,
                        "value_json":json.dumps(safe(val),separators=(",",":"))})
    lod_rows=[]
    for family,items in sorted(lod_groups.items()):
        lods=sorted({int(m.group(1)) for x in items if (m:=re.search(r"_LOD(\d+)",x["object_name"]))})
        lod_rows.append({"mesh_family":family,"mesh_count":len(items),"lod_levels_json":json.dumps(lods),
            "min_vertex_count":min(int(x["vertex_count"]) for x in items),
            "max_vertex_count":max(int(x["vertex_count"]) for x in items),
            "vertex_counts_by_lod_json":json.dumps({str(l):[int(x["vertex_count"]) for x in items if re.search(r"_LOD"+str(l)+r"(?=_)",x["object_name"])] for l in lods},separators=(",",":")),
            "stream_statuses_json":json.dumps(dict(collections.Counter(x["resource_status"] for x in items)),separators=(",",":"))})
    write_csv(out/"01_MESH_STREAM_DATA.csv",["asset_path","bundle","assets_file","path_id","object_name","vertex_count","stream_path","stream_filename","stream_offset","stream_size_declared","stream_bytes_read","stream_sha256","stream_head_hex","inline_vertex_bytes","channel_count_used","channel_layout_json","stride_by_stream_json","vertex_bytes_expected_from_layout","stream_matches_layout_size","index_buffer_bytes","index_format","mesh_vertex_compressed","local_bounds_json","resource_status"],mesh_streams)
    write_csv(out/"02_MESH_CHANNEL_LAYOUT.csv",["asset_path","bundle","path_id","mesh_name","channel_index","attribute","stream","offset","format","format_name","dimension","component_bytes","field_bytes"],mesh_channels)
    write_csv(out/"03_TEXTURE_IMAGE_STATS.csv",["texture_name","material_property","cab","path_id","bundle","width","height","texture_format","mip_count","complete_image_size","stream_path","stream_offset","stream_size_declared","stream_bytes_read","stream_sha256","image_mode","image_size","image_bands_json","channel_stats_json","resource_status","decode_status"],texture_stats)
    write_csv(out/"04_TEXTURE_CHANNEL_STATS.csv",["texture_name","material_property","band","min","max","zero_pct","below_64_pct","below_128_pct","above_192_pct","above_250_pct"],texture_channels)
    write_csv(out/"05_SHADER_PROPERTY_METADATA.csv",["shader_name","shader_cab","property_name","description","type","flags","default_values_json","default_texture_json","relevant"],shader_props)
    write_csv(out/"06_MATERIAL_EFFECT_VALUES.csv",["asset_path","material_bundle","material_path_id","field","property_name","value_json"],material_values)
    write_csv(out/"07_GRASS_MESH_LOD_SUMMARY.csv",["mesh_family","mesh_count","lod_levels_json","min_vertex_count","max_vertex_count","vertex_counts_by_lod_json","stream_statuses_json"],lod_rows)
    write_csv(out/"08_ERRORS.csv",["stage","bundle","detail"],errors)
    mesh_status=collections.Counter(x.get("resource_status","") for x in mesh_streams)
    tex_status=collections.Counter(x.get("resource_status","") for x in texture_stats)
    tex_decode=collections.Counter(x.get("decode_status","") for x in texture_stats)
    mesh_match=sum(1 for x in mesh_streams if x.get("stream_matches_layout_size"))
    stream_hashes=collections.Counter(x.get("stream_sha256","") for x in mesh_streams if x.get("stream_sha256"))
    lines=["ANIIMO STREAMED GRASS MESH + TEXTURE ANALYSIS V12","UNITYPY="+version,
        "MESH_OBJECT_ROWS={}".format(len(mesh_streams)),"MESH_RESOURCE_STATUSES="+json.dumps(mesh_status,sort_keys=True),
        "MESH_STREAM_BYTES_READ={}".format(sum(int(x.get("stream_bytes_read") or 0) for x in mesh_streams)),
        "MESH_STREAM_MATCHES_LAYOUT_SIZE={}".format(mesh_match),
        "MESH_UNIQUE_STREAM_HASHES={}".format(len(stream_hashes)),
        "MESH_CHANNEL_LAYOUT_ROWS={}".format(len(mesh_channels)),
        "TEXTURE_OBJECTS_ANALYZED={}".format(len(texture_stats)),
        "TEXTURE_RESOURCE_STATUSES="+json.dumps(tex_status,sort_keys=True),
        "TEXTURE_DECODE_STATUSES="+json.dumps(tex_decode,sort_keys=True),
        "TEXTURE_UNIQUE_STREAM_HASHES={}".format(len({x.get("stream_sha256") for x in texture_stats if x.get("stream_sha256")})),
        "TEXTURE_CHANNEL_STATS_ROWS={}".format(len(texture_channels)),
        "SHADER_NAMES="+json.dumps(sorted({x["shader_name"] for x in shader_props if x["shader_name"]})),
        "SHADER_PROPERTY_ROWS={}".format(len(shader_props)),
        "RELEVANT_SHADER_PROPERTIES={}".format(sum(1 for x in shader_props if x["relevant"])),
        "MATERIAL_EFFECT_VALUE_ROWS={}".format(len(material_values)),
        "GRASS_MESH_FAMILIES={}".format(len(lod_rows)),
        "ERROR_ROWS={}".format(len(errors)),
        "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE","INPUT_FILES_MODIFIED=FALSE",
        "MAX_OUTPUT_FILE_BYTES={}".format(MAX_OUTPUT)]
    (out/"00_REPORT.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
    for f in out.iterdir():
        if f.is_file() and f.stat().st_size>MAX_OUTPUT:raise SystemExit("OUTPUT_TOO_LARGE="+str(f))
    print("\n".join(lines),flush=True)
if __name__=="__main__":main()
